#!/usr/bin/env python3
"""veil_agent.py — outbound-only WebSocket telemetry agent for the VEIL lab.

Connects to the SOC dashboard at ws://<windows_ip>:8765, answers three fixed
commands (scan / logs / ping), and reconnects automatically if the link drops.

This agent does NOT execute arbitrary commands: only the three hardcoded actions
below are implemented. It is a lab telemetry client, not a general remote shell.
"""
import asyncio
import os
import sys

try:
    import websockets
except ImportError:  # pragma: no cover
    sys.exit("veil_agent: missing dependency — install with: sudo apt install python3-websockets")

HERE = os.path.dirname(os.path.abspath(__file__))
FINDINGS_PATH = os.path.join(HERE, "detector", "findings.jsonl")
TEST_LOG_PATH = os.path.join(HERE, "test-log.md")
RECONNECT_DELAY = 5  # seconds


async def handle_command(message):
    """Return the response text for one of the three fixed commands."""
    message = message.strip()

    if message == "ping":
        return "pong"

    if message == "scan":
        proc = await asyncio.create_subprocess_shell(
            "python3 detector/detect.py",
            cwd=HERE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()
        try:
            with open(FINDINGS_PATH, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            return "[AGENT] findings.jsonl not found."

    if message == "logs":
        try:
            with open(TEST_LOG_PATH, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            return "[AGENT] test-log.md not found."
        return "\n".join(lines[-30:])

    return f"[AGENT] unknown command: {message}"


async def run(uri):
    async with websockets.connect(uri) as websocket:
        print(f"[AGENT] Connected to {uri}", flush=True)
        async for message in websocket:
            response = await handle_command(message)
            await websocket.send(response)


async def main(uri):
    while True:
        print(f"[AGENT] Connecting to {uri} ...", flush=True)
        try:
            await run(uri)
        except (OSError, websockets.exceptions.WebSocketException):
            pass
        print(f"[AGENT] Connection lost. Reconnecting in {RECONNECT_DELAY}s...", flush=True)
        await asyncio.sleep(RECONNECT_DELAY)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: python3 {os.path.basename(sys.argv[0])} <windows_ip>")
    try:
        asyncio.run(main(f"ws://{sys.argv[1]}:8765"))
    except KeyboardInterrupt:
        print("\n[AGENT] Stopped.", flush=True)
