// ============================================================
//  ble_sniffer v0.3 — BLE-Datenlogger für DONT PANIC Feldarbeit
//  Ziel: roh loggen, nichts filtern, nichts unterdrücken.
//
//  ZWEI Ausgaben:
//   1) WLAN-Webserver (sniffer.local): /stats /dump /clear
//      -> Daten abholbar ohne Kabel (Peters Idee)
//   2) LittleFS-Flash: dedupliziert (1 Eintrag/Gerät pro 30s,
//      sofort bei jeder Payload-/Namen-/RSSI-Änderung >10dBm)
//
//  WLAN-Provisioning (KEIN Passwort im Code!):
//    Seriell: wifi <SSID> <Passwort>   -> wird im NVS gespeichert
//    Seriell: wifi_clear                -> Zugangsdaten löschen
//
//  Seriell-Kommandos: dump / clear / stats / wifi ... / wifi_clear
//
//  Lektion aus DontPanik v1.4.3: IM Callback kopieren, NIEMALS
//  getResults() aus dem Loop lesen (Task-Race -> Heap-Korruption).
// ============================================================
#include <NimBLEDevice.h>
#include <LittleFS.h>
#include <WiFi.h>
#include <WebServer.h>
#include <ArduinoOTA.h>
#include <ESPmDNS.h>
#include <Preferences.h>
#include <esp_now.h>
#include "oui_shared.h"  // GLEICHER Identitaets-Algorithmus wie DontPanik (16.12.26)
#include <vector>
#include <mutex>

static NimBLEScan* gScan = nullptr;
static WebServer gHttp(80);
static Preferences gPrefs;

// ---- WLAN-Zustand ----
static String gSsid = "";
static bool gWifiWanted = false;
static uint32_t gLastWifiAttempt = 0;

// ---- Mutex-geschützter Puffer (Callback -> Loop) ----
// ACHTUNG: std::mutex crasht auf diesem Core (assert xQueueSemaphoreTake),
// wenn der NimBLE-Callback ihn vor der Konstruktion berührt. FreRTOS-Mutex
// explizit in setup() VOR NimBLE-Init anlegen + Null-Check im Callback.
static SemaphoreHandle_t gBufMutex = nullptr;
struct SniffRec {
  uint32_t ts;
  int rssi;
  std::string mac;
  std::string name;
  std::string manuf;
  std::string payload;
};
static std::vector<SniffRec> gBuf;

// ---- Dedupe-Zustand (nur im Loop verwendet) ----
struct SeenEntry {
  std::string sig;
  int rssi;
  uint32_t lastMs;
};
static std::vector<SeenEntry> gSeen;
static const uint32_t DEDUP_MS = 30000;
static const int RSSI_DELTA = 10;

// ---- ESP-NOW Broadcast (v0.5, Peters v1.7-Plan) ----
// Blind senden alle 5s, kein Handshake, kein Takt (v1: "simpel loesen").
// DontPanik faengt was es kann; staerkerer RSSI gewinnt beim Mischen.
// Feste Tabelle statt Vektor: keine Allokationen, kein Stau.
struct EspDev { char mac[18]; char name[24]; int rssi; uint32_t ts; };
static EspDev gEspDevs[40];
static uint8_t gEspDevCount = 0;
static uint32_t gLastEspNowMs = 0;
static const uint32_t ESPNOW_PERIOD_MS = 5000;
static const uint32_t ESPNOW_TTL_MS = 60000;
static uint8_t gBroadcastMac[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};

static void espNowNote(const char* mac, const char* name, int rssi) {
  uint32_t now = millis();
  for (uint8_t i = 0; i < gEspDevCount; i++) {
    if (strcmp(gEspDevs[i].mac, mac) == 0) {
      if (rssi > gEspDevs[i].rssi || (now - gEspDevs[i].ts) > 15000) {
        gEspDevs[i].rssi = rssi;
        gEspDevs[i].ts = now;
        snprintf(gEspDevs[i].name, sizeof(gEspDevs[i].name), "%s", name);
      }
      return;
    }
  }
  if (gEspDevCount < 40) {
    EspDev& e = gEspDevs[gEspDevCount++];
    snprintf(e.mac, sizeof(e.mac), "%s", mac);
    snprintf(e.name, sizeof(e.name), "%s", name);
    e.rssi = rssi;
    e.ts = now;
  }
}

static void espNowBroadcast() {
  uint32_t now = millis();
  char pkt[250];
  size_t pos = 0;
  for (uint8_t i = 0; i < gEspDevCount; i++) {
    if ((now - gEspDevs[i].ts) > ESPNOW_TTL_MS) continue;
    char entry[64];
    int elen = snprintf(entry, sizeof(entry), "S1|%s|%d|%s\n",
                        gEspDevs[i].mac, gEspDevs[i].rssi, gEspDevs[i].name);
    if (elen <= 0) continue;
    if (pos + (size_t)elen >= sizeof(pkt)) {
      esp_now_send(gBroadcastMac, (uint8_t*)pkt, pos);
      pos = 0;
    }
    memcpy(pkt + pos, entry, elen);
    pos += elen;
  }
  if (pos > 0) esp_now_send(gBroadcastMac, (uint8_t*)pkt, pos);
}

// ---- Flash-Limits ----
static const size_t FILE_MAX = 500000;   // 2x500KB passen in min_spiffs (1.2MB)
static const char* F1 = "/sniff1.log";
static const char* F2 = "/sniff2.log";
static bool gFsOk = false;
static bool gStopped = false;
static uint32_t gPktTotal = 0;
static uint32_t gPktLogged = 0;
static uint32_t gBootMs = 0;

static String toHex(const uint8_t* d, size_t len, size_t maxLen = 240) {
  String out;
  size_t n = len < maxLen ? len : maxLen;
  out.reserve(n * 2);
  static const char* hexd = "0123456789ABCDEF";
  for (size_t i = 0; i < n; i++) {
    out += hexd[d[i] >> 4];
    out += hexd[d[i] & 0x0F];
  }
  return out;
}

static String recToLine(const SniffRec& r) {
  String line = "PKT|";
  line += String(r.ts); line += "|";
  line += String(r.rssi); line += "|";
  line += r.mac.c_str(); line += "|";
  String nm = r.name.c_str();
  nm.replace('|', '/');
  line += nm; line += "|";
  line += toHex((const uint8_t*)r.manuf.data(), r.manuf.size()); line += "|";
  line += toHex((const uint8_t*)r.payload.data(), r.payload.size());
  return line;
}

class SniffCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* dev) override {
    if (!dev) return;
    SniffRec rec;
    rec.ts = millis();
    rec.rssi = dev->getRSSI();
    rec.mac = dev->getAddress().toString();
    rec.name = dev->haveName() ? dev->getName() : "";
    if (rec.name.length() == 0) {
      // GLEICHER Algorithmus wie DontPanik (Peters Regel 16.12.26): kein
      // GAP-Name -> Hersteller + MAC (oui_shared.h = identische Datenbasis
      // fuer das Matching in der Liste).
      String macStr = toUpperMac(String(rec.mac.c_str()));  // gross wie DontPanik (16.12.26)
      String manu = lookupMacOui(macStr);
      rec.name = manu.length() ? (manu + " " + macStr).c_str() : macStr.c_str();
    }
    if (dev->haveManufacturerData()) rec.manuf = dev->getManufacturerData();
    const std::vector<uint8_t>& pl = dev->getPayload();
    if (!pl.empty()) {
      rec.payload.assign((const char*)pl.data(), pl.size());
    }
    espNowNote(rec.mac.c_str(), rec.name.c_str(), rec.rssi);  // vor move!
    if (!gBufMutex) return;
    if (xSemaphoreTake(gBufMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
      if (gBuf.size() < 128) gBuf.push_back(std::move(rec));  // begrenzt: bei FS-Stau nicht in den Absturz stauen
      xSemaphoreGive(gBufMutex);
    }
  }
};
static SniffCallbacks gSniffCb;

static bool shouldLog(const SniffRec& r) {
  // Identitaet = Name + Anfang von Manuf/Payload. FRUEHER lagen die
  // kompletten Payloads in jeder Signatur -> gSeen hat den Heap
  // gefressen (102k -> 62k -> Absturz). 12 Bytes reichen zur Identitaet.
  std::string sig = r.name + "|";
  sig.append(r.manuf.data(), r.manuf.size() > 12 ? 12 : r.manuf.size());
  sig += "|";
  sig.append(r.payload.data(), r.payload.size() > 12 ? 12 : r.payload.size());
  for (auto& e : gSeen) {
    if (e.sig == sig) {
      bool changed = (r.rssi - e.rssi > RSSI_DELTA) || (e.rssi - r.rssi > RSSI_DELTA);
      bool aged = (r.ts - e.lastMs) >= DEDUP_MS;
      if (changed || aged) {
        e.rssi = r.rssi;
        e.lastMs = r.ts;
        return true;
      }
      return false;
    }
  }
  if (gSeen.size() < 256) {
    gSeen.push_back({sig, r.rssi, r.ts});
  }
  return true;
}

static size_t fileSize(const char* path) {
  File f = LittleFS.open(path, "r");
  if (!f) return 0;
  size_t s = f.size();
  f.close();
  return s;
}

static uint8_t gFsFail = 0;
static void fsAppend(const String& line) {
  if (!gFsOk || gStopped) return;
  const char* path = F1;
  if (fileSize(F1) >= FILE_MAX) {
    path = F2;
    if (fileSize(F2) >= FILE_MAX) {
      if (!gStopped) {
        Serial.println("STAT|FLASH-VOLL|Logging gestoppt");
        gStopped = true;
      }
      return;
    }
  }
  size_t before = fileSize(path);
  bool ok = false;
  File f = LittleFS.open(path, "a");
  if (f) {
    f.println(line);
    f.close();
    // SELBSTPRUEFUNG: 'open' kann gelingen obwohl die Bytes
    // verschwinden (Dateisystem-Schaden nach Absturz mitten im
    // Schreiben). Nur wenn die Datei WIRKLICH gewachsen ist, zaehlt es.
    ok = (fileSize(path) > before);
  }
  if (ok) {
    gPktLogged++;
    gFsFail = 0;
  } else {
    // Nach 3 Fehlern: LittleFS neu formatieren. Die Daten sind dann
    // ohnehin weg — und ohne Format endet der Sniffer im
    // Absturz-Kreislauf (Puffer staut, Heap stirbt).
    if (++gFsFail >= 3) {
      Serial.println("STAT|FS-DEFEKT|formatiere LittleFS neu");
      LittleFS.format();
      gFsOk = LittleFS.begin(true);
      gFsFail = 0;
    }
  }
}

static void streamFile(WiFiClient& c, const char* path) {
  File f = LittleFS.open(path, "r");
  if (!f) return;
  while (f.available()) {
    c.println(f.readStringUntil('\n'));
  }
  f.close();
}

// Reset-Grund merken — beim naechsten Selbst-Reset steht die Ursache in /stats
static const char* resetReasonName() {
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "POWERON";
    case ESP_RST_EXT:     return "EXT";
    case ESP_RST_SW:      return "SW";
    case ESP_RST_PANIC:   return "PANIC";
    case ESP_RST_INT_WDT: return "INT_WDT";
    case ESP_RST_TASK_WDT:return "TASK_WDT";
    case ESP_RST_WDT:     return "WDT";
    case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";
    case ESP_RST_BROWNOUT:return "BROWNOUT";
    case ESP_RST_SDIO:    return "SDIO";
    default: return "?";
  }
}

static String statsText() {
  String s = "ble_sniffer v0.4\n";
  s += "reset=" + String(resetReasonName()) + "\n";
  s += "uptime_s=" + String((millis() - gBootMs) / 1000) + "\n";
  s += "pakete=" + String(gPktTotal) + "\n";
  s += "geloggt=" + String(gPktLogged) + "\n";
  s += "heap=" + String(ESP.getFreeHeap()) + "\n";
  s += "flash1=" + String(fileSize(F1)) + "\n";
  s += "flash2=" + String(fileSize(F2)) + "\n";
  s += "log_stopped=" + String(gStopped ? 1 : 0) + "\n";
  s += "wifi=" + (WiFi.status() == WL_CONNECTED ? WiFi.SSID() : String("nicht verbunden")) + "\n";
  s += "ip=" + (WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString() : String("nicht verbunden")) + "\n";
  s += "channel=" + String(WiFi.channel()) + "\n";
  return s;
}

static void handleRoot() {
  gHttp.send(200, "text/plain", statsText());
}
static void handleStats() {
  gHttp.send(200, "text/plain", statsText());
}
static void handleDump() {
  gHttp.setContentLength(CONTENT_LENGTH_UNKNOWN);
  gHttp.send(200, "text/plain", "");
  auto streamFile = [](const char* path) {
    File f = LittleFS.open(path, "r");
    if (!f) return;
    while (f.available()) {
      gHttp.sendContent(f.readStringUntil('\n'));
      gHttp.sendContent("\n");
    }
    f.close();
  };
  streamFile(F1);
  streamFile(F2);
  gHttp.sendContent("DUMP|ENDE\n");
}
static void handleClear() {
  LittleFS.remove(F1);
  LittleFS.remove(F2);
  gStopped = false;
  gHttp.send(200, "text/plain", "CLEAR|OK\n");
}

static void wifiConnect() {
  if (gSsid.length() == 0) return;
  gWifiWanted = true;
  gLastWifiAttempt = millis();
  WiFi.mode(WIFI_STA);
  WiFi.begin(gSsid.c_str(), gPrefs.getString("wpass", "").c_str());
  Serial.println("WLAN: verbinde mit " + gSsid + " ...");
}

void setup() {
  gBootMs = millis();
  Serial.begin(115200);
  delay(300);
  Serial.println("=== BLE SNIFFER v0.4 — DontPanik Feldarbeit ===");
  Serial.printf("[RESET] %s  heap=%u\n", resetReasonName(), ESP.getFreeHeap());
  Serial.println("PKT|millis|RSSI|MAC|Name|ManufHex|PayloadHex");
  Serial.println("Kommandos: dump / clear / stats / wifi <SSID> <Passwort> / wifi_clear");

  gFsOk = LittleFS.begin(true);
  Serial.println(String("LittleFS: ") + (gFsOk ? "OK" : "FEHLER"));

  gPrefs.begin("sniffcfg", false);
  gSsid = gPrefs.getString("wssid", "");
  if (gSsid.length() > 0) {
    wifiConnect();
  } else {
    // WLAN-Stack trotzdem initialisieren — WebServer startet sonst in
    // einen NULL-Semaphore-Assert (LwIP noch nicht hochgefahren).
    WiFi.mode(WIFI_STA);
    Serial.println("WLAN: kein Profil. 'wifi <SSID> <Passwort>' senden.");
  }

  gHttp.on("/", handleRoot);
  gHttp.on("/stats", handleStats);
  gHttp.on("/dump", handleDump);
  gHttp.on("/clear", handleClear);
  gHttp.begin();
  Serial.println("HTTP-Server gestartet (Port 80)");

  gBufMutex = xSemaphoreCreateMutex();

  // ESP-NOW Broadcast (v0.5): blind senden, kein Handshake
  WiFi.mode(WIFI_STA);
  if (esp_now_init() == ESP_OK) {
    esp_now_peer_info_t peer = {};
    memcpy(peer.peer_addr, gBroadcastMac, 6);
    peer.channel = 0; peer.ifidx = WIFI_IF_STA; peer.encrypt = false;
    esp_now_add_peer(&peer);
    Serial.println("ESP-NOW: bereit (Broadcast alle 5s)");
  } else {
    Serial.println("ESP-NOW: Init fehlgeschlagen");
  }

  NimBLEDevice::init("");
  gScan = NimBLEDevice::getScan();
  gScan->setActiveScan(true);
  gScan->setDuplicateFilter(false);
  gScan->setInterval(80);
  gScan->setWindow(60);
  gScan->setScanCallbacks(&gSniffCb, true);
  gScan->start(0, false);
  Serial.println("Sniffing...");
}

void loop() {
  // ESP-NOW: alle 5s die aktuelle Liste blind senden (v1: simpel)
  if ((millis() - gLastEspNowMs) >= ESPNOW_PERIOD_MS) {
    gLastEspNowMs = millis();
    espNowBroadcast();
  }

  // OTA: startet sobald WLAN da ist, danach Uploads vom Sofa moeglich
  {
    static bool otaStarted = false;
    if (!otaStarted && WiFi.status() == WL_CONNECTED) {
      ArduinoOTA.setHostname("sniffer");
      ArduinoOTA.begin();
      otaStarted = true;
      Serial.println("OTA bereit (hostname: sniffer)");
    }
    if (otaStarted) ArduinoOTA.handle();
  }

  // 1) Puffer holen
  std::vector<SniffRec> local;
  if (gBufMutex && xSemaphoreTake(gBufMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
    local.swap(gBuf);
    xSemaphoreGive(gBufMutex);
  }

  // 2) Flash: dedupliziert (Serial-Debug sparsam — USB-Chip dieser
  //    Platine produziert Müll, wichtig ist der WLAN-Weg)
  for (const SniffRec& r : local) {
    gPktTotal++;
    if (shouldLog(r)) fsAppend(recToLine(r));
  }

  // 3) WLAN-Wiederverbindung + mDNS
  if (gWifiWanted && WiFi.status() != WL_CONNECTED &&
      (millis() - gLastWifiAttempt) > 15000) {
    gLastWifiAttempt = millis();
    WiFi.disconnect();
    WiFi.begin(gSsid.c_str(), gPrefs.getString("wpass", "").c_str());
    Serial.println("WLAN: neuer Verbindungsversuch");
  }
  static bool mdnsUp = false;
  if (WiFi.status() == WL_CONNECTED && !mdnsUp) {
    if (MDNS.begin("sniffer")) {
      MDNS.addService("http", "tcp", 80);
      mdnsUp = true;
      Serial.println("mDNS: http://sniffer.local/");
    }
  }

  // 4) HTTP
  gHttp.handleClient();

  // 5) Seriell-Kommandos
  if (Serial.available()) {
    String cmd = Serial.readStringUntil('\n');
    cmd.trim();
    if (cmd == "dump") {
      Serial.println("--- sniff1 ---");
      File f = LittleFS.open(F1, "r");
      if (f) { while (f.available()) Serial.println(f.readStringUntil('\n')); f.close(); }
      Serial.println("--- sniff2 ---");
      f = LittleFS.open(F2, "r");
      if (f) { while (f.available()) Serial.println(f.readStringUntil('\n')); f.close(); }
      Serial.println("DUMP|ENDE");
    } else if (cmd == "clear") {
      LittleFS.remove(F1);
      LittleFS.remove(F2);
      gStopped = false;
      Serial.println("CLEAR|OK");
    } else if (cmd == "stats") {
      Serial.println(statsText());
    } else if (cmd.startsWith("wifi ")) {
      // Format: wifi <SSID> <Passwort>  (Passwort nie ins Log/Chat!)
      String rest = cmd.substring(5);
      int sp = rest.indexOf(' ');
      if (sp > 0) {
        String ssid = rest.substring(0, sp);
        String pass = rest.substring(sp + 1);
        gPrefs.putString("wssid", ssid);
        gPrefs.putString("wpass", pass);
        gSsid = ssid;
        Serial.println("WLAN-Profil gespeichert fuer: " + ssid);
        wifiConnect();
      } else {
        Serial.println("Format: wifi <SSID> <Passwort>");
      }
    } else if (cmd == "wifi_clear") {
      gPrefs.clear();
      gSsid = "";
      gWifiWanted = false;
      WiFi.disconnect(true);
      Serial.println("WLAN-Profil geloescht");
    }
  }

  // 6) Statistik alle 30s
  static uint32_t lastStat = 0;
  if (millis() - lastStat >= 30000) {
    Serial.println("STAT|" + String(millis()) + "|pakete=" + String(gPktTotal) +
                   "|geloggt=" + String(gPktLogged) + "|heap=" + String(ESP.getFreeHeap()) +
                   "|wifi=" + String(WiFi.status() == WL_CONNECTED ? 1 : 0));
    lastStat = millis();
  }
  delay(50);
}