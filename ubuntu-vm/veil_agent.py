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
HONEYPOT_LOG_PATH = os.path.join(HERE, "honeypot.log")
RESPONSE_LOG_PATH = os.path.join(HERE, "response.log")
RECONNECT_DELAY = 5  # seconds

# Live log tails returned for the "logs" command. honeypot.log carries attacker
# connection attempts and response.log carries healer remediations, so the
# dashboard's Honeypot / Remediation pages update without copying files.
LOG_SOURCES = (
    ("test-log.md", TEST_LOG_PATH, 30),
    ("honeypot.log", HONEYPOT_LOG_PATH, 80),
    ("response.log", RESPONSE_LOG_PATH, 40),
)


async def handle_command(message):
    """Return the response text for one of the three fixed commands."""
    message = message.strip()

    if message == "ping":
        return "pong"

    if message == "scan":
        # VEIL_SKIP_WEBHOOK: the dashboard sends its own de-duplicated Telegram
        # alerts for received HIGH findings. Detector-side webhook calls block
        # this handler for up to 5 s per HIGH finding (Telegram is unreachable
        # from the host-only lab network), which pushed the reply past the
        # dashboard's wait window and produced "did not return findings".
        env = dict(os.environ, VEIL_SKIP_WEBHOOK="1")
        proc = await asyncio.create_subprocess_shell(
            "python3 detector/detect.py",
            cwd=HERE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=env,
        )
        await proc.wait()
        try:
            with open(FINDINGS_PATH, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            return "[AGENT] findings.jsonl not found."

    if message == "logs":
        sections = []
        for label, path, count in LOG_SOURCES:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()
            except OSError:
                continue
            if not lines:
                continue
            sections.append(f"[AGENT] --- {label} (last {min(count, len(lines))} of {len(lines)} lines) ---")
            sections.extend(lines[-count:])
        if not sections:
            return "[AGENT] no log files found (test-log.md / honeypot.log / response.log)."
        return "\n".join(sections)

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
        except (OSError, websockets.exceptions.WebSocketException) as exc:
            # Show *why* the link failed: refused (nothing listening / wrong IP)
            # and timed out (wrong host or blocked by a firewall) look identical
            # in the log otherwise.
            print(f"[AGENT] {type(exc).__name__}: {exc}", flush=True)
        print(f"[AGENT] Connection lost. Reconnecting in {RECONNECT_DELAY}s...", flush=True)
        await asyncio.sleep(RECONNECT_DELAY)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: python3 {os.path.basename(sys.argv[0])} <windows_ip>")
    try:
        asyncio.run(main(f"ws://{sys.argv[1]}:8765"))
    except KeyboardInterrupt:
        print("\n[AGENT] Stopped.", flush=True)
