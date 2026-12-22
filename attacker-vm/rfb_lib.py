#!/usr/bin/env python3
"""Shared helpers for the VNC (RFB) verification tools (Kali attacker side).

Provides TCP-safe reads (recv_exact), the VNC-Auth DES challenge/response, and
common handshake steps so rfb_probe / rfb_auth / rfb_framebuffer / attack_chain
stay small and share one correct implementation.
"""
import socket
from Cryptodome.Cipher import DES

RFB_VERSION = b"RFB 003.008\n"
SECURITY_TYPES = {1: "None", 2: "VNC-Auth", 3: "RA2", 16: "Tight", 18: "TLS", 19: "VeNCrypt"}

# VNC-Auth key: each password byte's bits are reversed, then used as a DES key.
_BIT_REVERSE = bytes(int(f"{b:08b}"[::-1], 2) for b in range(256))


def bit_reverse(b: int) -> int:
    return _BIT_REVERSE[b]


def vnc_des_response(password: str, challenge: bytes) -> bytes:
    key = password.encode()[:8].ljust(8, b"\x00")
    key = bytes(_BIT_REVERSE[b] for b in key)
    return DES.new(key, DES.MODE_ECB).encrypt(challenge)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes, raising on early close (TCP may fragment)."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"connection closed after {len(buf)}/{n} bytes")
        buf += chunk
    return buf


def connect(host: str, port: int, timeout: float = 5) -> socket.socket:
    return socket.create_connection((host, port), timeout=timeout)


def read_banner(sock: socket.socket) -> bytes:
    return recv_exact(sock, 12)


def offered_security_types(sock: socket.socket) -> list:
    """Send the client version, then read and return the offered security types."""
    sock.sendall(RFB_VERSION)
    n = recv_exact(sock, 1)[0]
    if n == 0:
        rlen = int.from_bytes(recv_exact(sock, 4), "big")
        raise ConnectionError(f"server closed: {recv_exact(sock, rlen).decode(errors='replace')}")
    return list(recv_exact(sock, n))


def vnc_auth(sock: socket.socket, password: str):
    """Complete VNC-Auth (security type 2). Returns (challenge, error); error is None on success."""
    sock.sendall(b"\x02")
    challenge = recv_exact(sock, 16)
    sock.sendall(vnc_des_response(password, challenge))
    status = int.from_bytes(recv_exact(sock, 4), "big")
    if status != 0:
        rlen = int.from_bytes(recv_exact(sock, 4), "big")
        reason = recv_exact(sock, rlen).decode(errors="replace")
        return challenge, f"status={status} reason={reason!r}"
    return challenge, None
