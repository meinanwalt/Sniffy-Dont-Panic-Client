#!/usr/bin/env python3
"""
sniff_log.py — Mac-seitige Aufnahme fuer den BLE-Sniffer (DontPanik Feldarbeit)

Aufruf:
    python3 sniff_log.py                  # nimmt auf, stoppen mit Ctrl+C
    python3 sniff_log.py /dev/cu.usbserial-0001

Schreibt rohen Serial-Stream in ~/.hermes/cache/scratch/sniff_<timestamp>.log
Unbegrenzt — alles was der WROOM sendet landet auf der Platte.
"""
import os
import sys
import time
import datetime
import glob

PORT = sys.argv[1] if len(sys.argv) > 1 else "/dev/cu.usbserial-10"
OUTDIR = os.path.expanduser("~/.hermes/cache/scratch")

def find_port():
    if os.path.exists(PORT):
        return PORT
    candidates = sorted(glob.glob("/dev/cu.usbserial*") + glob.glob("/dev/cu.usbmodem*"))
    return candidates[0] if candidates else None

def main():
    port = find_port()
    if not port:
        print("Kein serieller Port gefunden. WROOM angeschlossen?")
        sys.exit(1)

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(OUTDIR, f"sniff_{ts}.log")
    print(f"Port: {port}")
    print(f"Log:  {path}")
    print("Aufnahme laeuft — Ctrl+C zum Stoppen")

    import subprocess
    subprocess.run(["stty", "-f", port, "115200", "cs8", "-cstopb", "-parenb", "raw", "-echo", "-hupcl"],
                   capture_output=True)

    fd = os.open(port, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
    lines = 0
    with open(path, "w") as out:
        out.write(f"=== sniff_log startet: {datetime.datetime.now()} port={port} ===\n")
        try:
            while True:
                try:
                    chunk = os.read(fd, 65536)
                    if chunk:
                        text = chunk.decode("ascii", errors="replace")
                        out.write(text)
                        out.flush()
                        lines += text.count("\n")
                except BlockingIOError:
                    pass
                except OSError:
                    pass
                time.sleep(0.05)
        except KeyboardInterrupt:
            out.write(f"\n=== gestoppt: {datetime.datetime.now()} zeilen={lines} ===\n")
    print(f"Fertig. {lines} Zeilen in {path}")

if __name__ == "__main__":
    main()