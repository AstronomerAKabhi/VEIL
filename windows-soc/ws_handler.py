"""WebSocket bridge between the VEIL dashboard and a remote endpoint agent.

The Ubuntu VM runs ``veil_agent.py`` and connects to ``ws://<windows-ip>:8765``.
This module hosts that server on a dedicated asyncio loop in a background
thread, keeps the live connection in a thread-safe object, and stores the most
recent findings/logs payloads so the Streamlit UI can read them on any rerun.

Protocol
--------
Server -> agent: plain-text commands (``"scan"``, ``"logs"``).
Agent -> server: JSON. The parser is deliberately tolerant because the agent
script is maintained separately on the Ubuntu box; any of these work::

    {"findings": [...]}                     {"type": "findings", "data": [...]}
    [ {...}, {...} ]                        "{\\"findings\\": [...]}"   (JSON string)
    {"logs": "line1\\nline2"}                {"type": "logs", "data": "..."}
    "raw log text"                          {"type": "logs", "data": ["line1", ...]}

A dict that looks like a single finding (has ``check`` / ``process_name`` /
``evidence``) is treated as a one-row scan result.

This is a demo transport: it binds 0.0.0.0 with no authentication, so keep it
on the lab network.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import threading
import time

import websockets

log = logging.getLogger("veil.ws")

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8765

# How often the server polls a connected agent for fresh findings/logs. The UI
# updates automatically from these snapshots, so the operator no longer has to
# click "Run Remote Scan" / "Fetch Live Logs" after running the attack.
POLL_INTERVAL = 3.0
SCAN_WAIT = 12.0
LOGS_WAIT = 5.0


# ---------------------------------------------------------------------------
# Payload normalisation
# ---------------------------------------------------------------------------
def _looks_like_finding(obj: dict) -> bool:
    return any(key in obj for key in ("check", "process_name", "evidence"))


def _parse_jsonl_findings(text: str) -> list[dict] | None:
    """Parse a JSON Lines payload (the agent sends findings.jsonl verbatim)."""
    rows: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            return None
        if not isinstance(obj, dict) or not _looks_like_finding(obj):
            return None
        rows.append(obj)
    return rows or None


def normalise_findings(payload) -> list[dict] | None:
    """Coerce an agent payload into a list of finding dicts (or None)."""
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            return None
        try:
            return normalise_findings(json.loads(text))
        except ValueError:
            return _parse_jsonl_findings(text)

    if isinstance(payload, list):
        rows = [row for row in payload if isinstance(row, dict)]
        return rows or None

    if isinstance(payload, dict):
        if _looks_like_finding(payload):
            return [payload]
        for key in ("findings", "results", "data", "items", "endpoint_findings"):
            if key in payload:
                rows = normalise_findings(payload[key])
                if rows is not None:
                    return rows
    return None


def normalise_logs(payload) -> str | None:
    """Coerce an agent payload into terminal text (or None)."""
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            return None
        if text[:1] in "{[":
            try:
                parsed = json.loads(text)
            except ValueError:
                return text
            return normalise_logs(parsed)
        return text

    if isinstance(payload, list):
        lines = [str(item) for item in payload]
        return "\n".join(lines) if lines else None

    if isinstance(payload, dict):
        for key in ("logs", "log", "output", "data", "lines"):
            if key in payload:
                text = normalise_logs(payload[key])
                if text is not None:
                    return text
    return None


# ---------------------------------------------------------------------------
# Connection holder
# ---------------------------------------------------------------------------
class AgentLink:
    """Thread-safe handle on the WebSocket server and its current agent."""

    def __init__(
        self, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, auto_poll: bool = True
    ) -> None:
        self.host = host
        self.port = port
        self.auto_poll = auto_poll

        self._lock = threading.RLock()
        self._send_lock = None
        self._poll_task = None
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ws = None
        self._peer: str | None = None
        self._connected_at: float | None = None
        self._listening = False
        self._server_error: str | None = None
        self._stop_event: asyncio.Event | None = None

        self._data: dict[str, object] = {}
        self._seq: dict[str, int] = {}
        self._updated: dict[str, float] = {}
        self._raw: dict[str, str] = {}
        self._agent_error: str | None = None
        self._agent_info: dict[str, object] = {}

    # -- lifecycle ---------------------------------------------------------
    def start(self, wait: float = 5.0) -> "AgentLink":
        """Start the server thread once; safe to call on every Streamlit rerun."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            ready = threading.Event()
            self._thread = threading.Thread(
                target=self._run, args=(ready,), name="veil-ws-server", daemon=True
            )
            self._thread.start()
        ready.wait(wait)
        return self

    def _run(self, ready: threading.Event) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._serve(ready))
        except Exception:  # pragma: no cover - defensive
            log.exception("WebSocket server loop crashed.")
            with self._lock:
                self._server_error = "WebSocket server thread crashed (see log)."
            ready.set()
        finally:
            try:
                loop.close()
            except Exception:
                pass

    async def _serve(self, ready: threading.Event) -> None:
        self._stop_event = asyncio.Event()
        self._send_lock = asyncio.Lock()

        # Retry the bind instead of giving up: another process may be holding
        # the port briefly (e.g. a second dashboard instance shutting down).
        while not self._stop_event.is_set():
            try:
                async with websockets.serve(
                    self._handle, self.host, self.port, ping_interval=20, ping_timeout=20
                ):
                    with self._lock:
                        self._listening = True
                        self._server_error = None
                    log.info("WebSocket server listening on %s:%d", self.host, self.port)
                    ready.set()
                    if self.auto_poll:
                        self._poll_task = asyncio.create_task(self._auto_sync())
                    try:
                        await self._stop_event.wait()
                    finally:
                        if self._poll_task is not None:
                            self._poll_task.cancel()
                            try:
                                await self._poll_task
                            except (asyncio.CancelledError, Exception):
                                pass
                            self._poll_task = None
                break  # stop() requested
            except OSError as exc:
                message = f"Port {self.port} unavailable ({exc})."
                log.error("WebSocket server could not bind: %s", message)
                with self._lock:
                    self._listening = False
                    self._server_error = message
                ready.set()
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    pass
            except Exception as exc:  # pragma: no cover - defensive
                log.exception("WebSocket server failed.")
                with self._lock:
                    self._listening = False
                    self._server_error = f"WebSocket server failed: {exc}"
                ready.set()
                break
        else:
            ready.set()

        with self._lock:
            self._listening = False

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the server cleanly (used by tests and tooling; the app daemonizes)."""
        loop = self._loop
        stop_event = self._stop_event
        if loop is not None and stop_event is not None and not loop.is_closed():
            loop.call_soon_threadsafe(stop_event.set)
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout)

    # -- agent handler -----------------------------------------------------
    async def _handle(self, websocket) -> None:
        peer = "%s:%s" % tuple(websocket.remote_address[:2])
        with self._lock:
            self._ws = websocket
            self._peer = peer
            self._connected_at = time.time()
            self._agent_error = None
        log.info("Agent connected from %s", peer)

        try:
            async for message in websocket:
                self._ingest(message)
        except websockets.ConnectionClosed:
            pass
        except Exception:  # pragma: no cover - defensive
            log.exception("Error while handling agent messages from %s", peer)
        finally:
            with self._lock:
                if self._ws is websocket:
                    self._ws = None
                    self._peer = None
                    self._connected_at = None
            log.info("Agent disconnected (%s)", peer)

    def _ingest(self, message) -> None:
        if isinstance(message, (bytes, bytearray)):
            message = bytes(message).decode("utf-8", "replace")

        payload = message
        if isinstance(message, str):
            text = message.strip()
            try:
                payload = json.loads(text)
            except ValueError:
                payload = text

        # Health reply to our "ping" command (must not be treated as logs).
        if (isinstance(payload, str) and payload.strip().lower() == "pong") or (
            isinstance(payload, dict) and str(payload.get("type", "")).lower() == "pong"
        ):
            self._store("pong", time.time())
            return

        if isinstance(payload, dict):
            kind = str(payload.get("type", "")).lower()
            if kind in ("error", "exception", "failed"):
                with self._lock:
                    self._agent_error = str(
                        payload.get("message") or payload.get("error") or payload
                    )[:500]
                return
            if kind in ("hello", "register", "handshake") or set(payload) <= {
                "type", "host", "hostname", "os", "user", "version", "agent",
            }:
                with self._lock:
                    for key, value in payload.items():
                        if isinstance(value, (str, int, float, bool)):
                            self._agent_info[key] = value
                log.info("Agent handshake: %s", self._agent_info)
                return

        findings = normalise_findings(payload)
        if findings is not None:
            with self._lock:
                # Keep the verbatim JSONL so the UI can verify the hash chain.
                if isinstance(message, str):
                    self._raw["findings"] = message.strip()
                else:
                    self._raw.pop("findings", None)
            self._store("findings", findings)
            log.info("Received %d finding(s) from agent.", len(findings))
            return

        logs = normalise_logs(payload)
        if logs is not None:
            self._store("logs", logs)
            log.info("Received %d log line(s) from agent.", logs.count("\n") + 1)
            return

        log.warning("Ignored unrecognised agent message: %.120r", payload)

    def _store(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = value
            self._seq[key] = self._seq.get(key, 0) + 1
            self._updated[key] = time.time()

    # -- automatic polling -------------------------------------------------
    async def _async_send(self, websocket, command: str) -> None:
        """Send a command, serialising concurrent sends on one connection."""
        lock = self._send_lock
        if lock is None:
            await websocket.send(command)
            return
        async with lock:
            await websocket.send(command)

    async def _wait_seq(self, key: str, since_seq: int, timeout: float) -> bool:
        """Wait (asynchronously) until ``key`` gets a newer sequence number."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._seq.get(key, 0) > since_seq:
                return True
            await asyncio.sleep(0.15)
        return False

    async def _auto_sync(self) -> None:
        """Keep the link's findings/logs fresh while an agent is connected.

        Uses the same ``scan`` / ``logs`` commands the UI buttons send, so the
        stock veil_agent.py works unchanged. One scan is in flight at a time,
        and each request waits for its reply before the next is queued so the
        agent's sequential handler never backs up.
        """
        await asyncio.sleep(1.0)
        while not self._stop_event.is_set():
            websocket = self._ws
            if websocket is None:
                await asyncio.sleep(0.5)
                continue
            try:
                scan_seq, _, _ = self.snapshot("findings")
                await self._async_send(websocket, "scan")
                # Never queue a second scan behind an unanswered one: the agent
                # handles commands sequentially, so wait for this reply (or a
                # disconnect) before sending the next request.
                while not self._stop_event.is_set() and self._ws is websocket:
                    if await self._wait_seq("findings", scan_seq, SCAN_WAIT):
                        break

                if self._ws is not websocket or self._stop_event.is_set():
                    continue
                logs_seq, _, _ = self.snapshot("logs")
                await self._async_send(websocket, "logs")
                await self._wait_seq("logs", logs_seq, LOGS_WAIT)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # connection closed mid-poll, etc.
                log.debug("Auto-poll failed: %s", exc)
            await asyncio.sleep(POLL_INTERVAL)

    # -- UI-facing API -----------------------------------------------------
    def is_alive(self) -> bool:
        """True while the server thread is running."""
        thread = self._thread
        return bool(thread is not None and thread.is_alive())

    def status(self) -> dict:
        with self._lock:
            return {
                "listening": self._listening,
                "port": self.port,
                "connected": self._ws is not None,
                "peer": self._peer,
                "connected_at": self._connected_at,
                "server_error": self._server_error,
                "agent_error": self._agent_error,
                "agent": dict(self._agent_info),
            }

    def snapshot(self, key: str) -> tuple[int, object, float]:
        """Return (sequence, value, updated_at) for ``findings`` or ``logs``."""
        with self._lock:
            return (
                self._seq.get(key, 0),
                self._data.get(key),
                self._updated.get(key, 0.0),
            )

    def raw(self, key: str) -> str | None:
        """Verbatim payload text (used to verify the findings hash chain)."""
        with self._lock:
            return self._raw.get(key)

    def send(self, command: str, timeout: float = 5.0) -> tuple[bool, str | None]:
        """Send a command to the connected agent (blocking, thread-safe)."""
        with self._lock:
            websocket = self._ws
            loop = self._loop
        if websocket is None or loop is None:
            return False, "No endpoint agent is connected."

        try:
            future = asyncio.run_coroutine_threadsafe(
                self._async_send(websocket, command), loop
            )
            future.result(timeout)
        except Exception as exc:
            log.error("Failed to send %r to agent: %s", command, exc)
            return False, str(exc)
        return True, None

    def wait_for(
        self, key: str, since_seq: int, timeout: float = 5.0
    ) -> tuple[object | None, float]:
        """Block until ``key`` has a newer value than ``since_seq``."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            seq, value, updated = self.snapshot(key)
            if seq > since_seq:
                return value, updated
            time.sleep(0.1)
        return None, 0.0


# ---------------------------------------------------------------------------
# Process-wide singleton
# ---------------------------------------------------------------------------
# The registry lives on the sys module because Streamlit clears and re-imports
# modules from the app directory whenever app.py changes. A module-level global
# would be reset, a second server would try to bind the same port, and the UI
# would flip to "Port 8765 unavailable" mid-demo. sys is never reloaded.
_LINK_LOCK = threading.Lock()
_REGISTRY_ATTR = "_veil_agent_links"


def _registry() -> dict:
    registry = getattr(sys, _REGISTRY_ATTR, None)
    if registry is None:
        registry = {}
        setattr(sys, _REGISTRY_ATTR, registry)
    return registry


def get_link(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> AgentLink:
    """Return the process-wide AgentLink, starting the server on first use."""
    with _LINK_LOCK:
        registry = _registry()
        key = (host, port)
        link = registry.get(key)
        if link is not None and link.is_alive():
            return link
        log.info("Starting endpoint WebSocket server on %s:%d.", host, port)
        link = AgentLink(host, port).start()
        registry[key] = link
        return link
