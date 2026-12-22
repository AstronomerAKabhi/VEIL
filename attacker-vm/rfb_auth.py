#!/usr/bin/env python3
# rfb_auth.py — full RFB handshake incl. VNC-Auth (DES) credential check.
# Usage: python3 rfb_auth.py <host> <port> <password_file>
import sys
from rfb_lib import (SECURITY_TYPES, connect, offered_security_types,
                     read_banner, vnc_auth)


def main():
    if len(sys.argv) != 4:
        print("Usage: python3 rfb_auth.py <host> <port> <password_file>")
        sys.exit(2)
    host, port = sys.argv[1], int(sys.argv[2])
    with open(sys.argv[3], "rb") as f:
        password = f.read().decode().rstrip("\r\n")

    try:
        with connect(host, port) as s:
            print(f"[{host}:{port}] server banner: {read_banner(s)!r}")
            types = offered_security_types(s)
            labels = [f"{t} ({SECURITY_TYPES.get(t, '?')})" for t in types]
            print(f"[{host}:{port}] offered security types: {labels}")

            if 2 not in types:
                print(f"[{host}:{port}] SKIP: no VNC-Auth offered; cannot test password")
                return

            challenge, err = vnc_auth(s, password)
            print(f"[{host}:{port}] challenge (16B): {challenge.hex()}")
            if err:
                print(f"[{host}:{port}] AUTH FAILED: {err}")
                sys.exit(1)
            print(f"[{host}:{port}] AUTH SUCCESS: password accepted (status=0)")
    except Exception as e:
        print(f"[{host}:{port}] ERROR: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
