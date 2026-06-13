#!/usr/bin/env python3
"""UDP listener for the poops shellcode internal log (LOG_SERVER:8080).
Run on the PC whose LAN IP you put in LOG_SERVER (poops_debug.lua).
    python scripts/udp_log_listener.py
Each shellcode LOG()/log_hex line arrives as one UDP datagram."""
import socket, sys, time

PORT = 8080
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", PORT))
print(f"[*] listening UDP 0.0.0.0:{PORT} (Ctrl+C to stop)")
try:
    while True:
        data, addr = s.recvfrom(4096)
        ts = time.strftime("%H:%M:%S")
        try:
            txt = data.decode("utf-8", "replace").rstrip("\n")
        except Exception:
            txt = data.hex()
        print(f"[{ts}] {addr[0]}: {txt}")
        sys.stdout.flush()
except KeyboardInterrupt:
    print("\n[*] bye")
