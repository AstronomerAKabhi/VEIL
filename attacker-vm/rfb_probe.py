#!/usr/bin/env python3
# rfb_probe.py — verifies a port speaks the RFB (VNC) protocol.
# Usage: python3 rfb_probe.py <host> <port>
import sys
from rfb_lib import connect, recv_exact


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 rfb_probe.py <host> <port>")
        sys.exit(2)
    host, port = sys.argv[1], int(sys.argv[2])
    try:
        with connect(host, port) as s:
            banner = recv_exact(s, 12)
            print(f"[{host}:{port}] banner: {banner!r}")
            if banner.startswith(b"RFB "):
                print(f"[{host}:{port}] CONFIRMED: RFB protocol detected")
                print(f"[{host}:{port}] advertised version: "
                      f"{banner.decode(errors='replace').strip()}")
            else:
                print(f"[{host}:{port}] NOT RFB — got: {banner!r}")
    except Exception as e:
        print(f"[{host}:{port}] ERROR: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
