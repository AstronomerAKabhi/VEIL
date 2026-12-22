#!/usr/bin/env python3
"""honeypot.py — a fake VNC server on port 5900 that logs unauthorized connection attempts.

Mimics the start of the RFB handshake (greeting -> VncAuth -> accept ANY password),
logs the source IP, then safely drops the connection. Pure standard library, threaded.

NOTE: the task brief omitted sending the VncAuth challenge. A real client (vncviewer)
blocks waiting for the 16-byte challenge after it picks VncAuth, so the challenge MUST
be sent before reading the client's 16-byte response — otherwise the handshake deadlocks.
"""
import datetime
import os
import socket
import struct
import threading

from utils import get_geoip

HOST = "0.0.0.0"
PORT = 5900
LOG_PATH = os.path.expanduser("~/vnc-project/honeypot.log")

RFB_VERSION = b"RFB 003.008\n"
CHALLENGE = bytes(range(16))  # 16-byte challenge; the response is never validated

ATTACKER_IP = ""  # set at startup from the operator's manual input


def detect_local_ips():
    """Best-effort detection of this VM's non-loopback IPv4 addresses."""
    ips = set()
    # 1. enumerate interface addresses via ioctl (Linux, no external tools)
    try:
        import fcntl
        for _, name in socket.if_nameindex():
            if name == "lo":
                continue
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))
                ip = socket.inet_ntoa(packed[20:24])
                if not ip.startswith("127."):
                    ips.add(ip)
                s.close()
            except OSError:
                continue
    except (ImportError, OSError):
        pass
    # 2. fallback: UDP connect trick (returns the primary routable IP)
    if not ips:
        for target in ("8.8.8.8", "1.1.1.1"):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect((target, 80))
                ips.add(s.getsockname()[0])
                s.close()
                break
            except OSError:
                continue
    # 3. fallback: hostname resolution
    if not ips:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if not ip.startswith("127."):
                    ips.add(ip)
        except OSError:
            pass
    return sorted(ips)


def prompt_attacker_ip():
    """Ask the operator for the attacker (Kali) VM's IP. Empty when non-interactive."""
    try:
        return input("Attacker VM IP (Enter to skip): ").strip()
    except (EOFError, KeyboardInterrupt):
        return ""


def log(msg):
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    line = f"{ts} {msg}"
    print(line, flush=True)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as e:
        print(f"{ts} [HONEYPOT] log write failed: {e}", flush=True)


def recv_exact(conn, n, timeout=10):
    """Read exactly n bytes (or whatever arrives before timeout/EOF)."""
    conn.settimeout(timeout)
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def handle(conn, addr):
    ip = addr[0]
    geoip = get_geoip(ip)
    tag = " [attacker]" if ATTACKER_IP and ip == ATTACKER_IP else ""
    log(f"[HONEYPOT] Connection from {ip} ({geoip}){tag}")
    try:
        conn.sendall(RFB_VERSION)                    # 1. server greeting
        recv_exact(conn, 12)                          # 2. client's protocol version
        conn.sendall(b"\x01\x02")                     # 3. one security type: VncAuth(2)
        recv_exact(conn, 1)                           # 4. client picks VncAuth
        conn.sendall(CHALLENGE)                       # 5. 16-byte challenge
        recv_exact(conn, 16)                          # 6. client's response (not validated)
        conn.sendall(b"\x00\x00\x00\x00")             # 7. auth success — accept anything
        log("[HONEYPOT] Authentication attempted (logged).")
        # 8-9. let the client fully "connect", then the finally block drops it:
        recv_exact(conn, 1)                           # ClientInit (shared flag)
        pixfmt = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        name = b"Honeypot"
        conn.sendall(struct.pack(">HH", 1280, 800) + pixfmt + struct.pack(">I", len(name)) + name)
    except (socket.timeout, OSError) as e:
        log(f"[HONEYPOT] Connection from {ip} ended early: {e}")
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    global ATTACKER_IP
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

    victim_ips = detect_local_ips()
    victim_str = ", ".join(victim_ips) if victim_ips else "(could not detect)"

    ATTACKER_IP = prompt_attacker_ip()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(16)

    log(f"[HONEYPOT] Victim VM IP(s): {victim_str}")
    if ATTACKER_IP:
        log(f"[HONEYPOT] Attacker VM IP: {ATTACKER_IP}")
    log(f"[HONEYPOT] Listening on {HOST}:{PORT}")
    if victim_ips:
        log(f"[HONEYPOT] From the attacker VM run:  vncviewer {victim_ips[0]}::{PORT}")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        log("[HONEYPOT] Shutting down")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
