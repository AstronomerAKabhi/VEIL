#!/usr/bin/env python3
"""Shared helper utilities for the VNC-lab detector and honeypot (stdlib only)."""
import ipaddress
import json
import urllib.request

IP_API_URL = "http://ip-api.com/json/{ip}?fields=status,country,city"


def get_geoip(ip_address):
    """Return a human-readable location for an IP address.

    Non-public addresses (private, loopback, link-local, reserved, etc.) are
    resolved locally as "Private Lab Network" — no network call. Public
    addresses are looked up via ip-api.com with a 2s timeout; any failure
    (no internet, bad IP, API error) returns "Unknown".
    """
    try:
        ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return "Unknown"

    if not ip.is_global:
        return "Private Lab Network"

    url = IP_API_URL.format(ip=ip_address)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vnc-lab-detector/1.0"})
        with urllib.request.urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return "Unknown"

    if data.get("status") != "success":
        return "Unknown"
    parts = [p for p in (data.get("city"), data.get("country")) if p]
    return ", ".join(parts) if parts else "Unknown"
