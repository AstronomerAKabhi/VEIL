"""Telegram alerting for HIGH-severity VEIL findings.

The Ubuntu detector pushes its own alerts from ``detect.py``; this module gives
the dashboard the same capability, so a remote scan can alert the analyst even
when the endpoint cannot reach the internet. It talks to the Telegram Bot API
with stdlib ``urllib`` only — no extra dependency.

Design notes
------------
* Credentials are never rendered: :func:`status` returns masked values only.
* Alerts are de-duplicated by a content fingerprint kept in
  ``telegram_state.json``, so rescanning unchanged evidence does not spam.
* Every failure is returned as a message, never raised: alerting must never
  break the scan flow.

Config lookup (the first complete bot_token/chat_id pair wins)
-------------------------------------------------------------
1. Environment: ``VEIL_TELEGRAM_BOT_TOKEN`` + ``VEIL_TELEGRAM_CHAT_ID``
2. ``.streamlit/secrets.toml``::

       [telegram]
       bot_token = "123456:ABC..."
       chat_id = "123456789"

3. ``telegram_config.json`` in the project folder or a supplied lab folder::

       {"bot_token": "123456:ABC...", "chat_id": "123456789"}

``VEIL_TELEGRAM_API_BASE`` overrides the API host (used by the self-tests to
point at a local fake server).
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import time
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
API_BASE = os.environ.get("VEIL_TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")
STATE_FILE = "telegram_state.json"

CHECK_TITLES = {
    "A": "Kernel-thread masquerade",
    "B": "VNC on non-allowlisted port",
    "D": "File integrity (FIM)",
}

MAX_TEXT = 4000          # Telegram hard limit is 4096 characters
MAX_EVIDENCE = 400
MAX_SENT_MEMORY = 500
MAX_LOG_ENTRIES = 20


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
def _mask(value: str, keep: int = 4) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "…" + value[-2:]


def _read_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _read_secrets(path: str) -> dict:
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
        return {}
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, ValueError):
        return {}
    section = data.get("telegram")
    return section if isinstance(section, dict) else data


def _pair(source: dict) -> tuple[str, str]:
    token = str(source.get("bot_token") or source.get("token") or "").strip()
    chat = str(source.get("chat_id") or source.get("chat") or "").strip()
    return token, chat


def load_config(extra_dirs=()) -> dict:
    """Resolve Telegram credentials and report where they came from."""
    config = {"bot_token": "", "chat_id": "", "source": ""}

    token = os.environ.get("VEIL_TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.environ.get("VEIL_TELEGRAM_CHAT_ID", "").strip()
    if token and chat:
        config.update(bot_token=token, chat_id=chat, source="environment")
        return config

    secrets_path = os.path.join(BASE_DIR, ".streamlit", "secrets.toml")
    token, chat = _pair(_read_secrets(secrets_path))
    if token and chat:
        config.update(bot_token=token, chat_id=chat, source=".streamlit/secrets.toml")
        return config

    for folder in [BASE_DIR, *[d for d in extra_dirs if d]]:
        path = os.path.join(folder, "telegram_config.json")
        payload = _read_json(path)
        if isinstance(payload, dict):
            token, chat = _pair(payload)
            if token and chat:
                config.update(bot_token=token, chat_id=chat, source=path)
                return config

    return config


def status(config: dict | None = None) -> dict:
    cfg = config or load_config()
    return {
        "configured": bool(cfg.get("bot_token") and cfg.get("chat_id")),
        "source": cfg.get("source", ""),
        "bot": _mask(cfg.get("bot_token", "")),
        "chat": _mask(cfg.get("chat_id", "")),
    }


# ---------------------------------------------------------------------------
# Message formatting
# ---------------------------------------------------------------------------
def _text(value) -> str:
    return html.escape(str(value), quote=False)


def _clip(value, limit: int) -> str:
    text = str(value).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def format_finding(finding: dict, host: str | None = None) -> str:
    """Render a finding as Telegram HTML (the Discord embed's fields)."""
    check = str(finding.get("check", "")).strip().upper()[:1]
    severity = str(finding.get("severity", "")).strip().upper() or "UNKNOWN"

    lines = [
        f"🚨 <b>VEIL {_text(severity)} SEVERITY ALERT</b>",
        f"<b>Check</b> {_text(check or '?')} — {_text(CHECK_TITLES.get(check, 'Detector finding'))}",
    ]

    process = finding.get("process_name")
    if process:
        pid = finding.get("pid")
        suffix = f" (PID {_text(pid)})" if pid not in (None, "") else ""
        lines.append(f"<b>Process</b> <code>{_text(process)}</code>{suffix}")

    port = finding.get("port")
    if port not in (None, ""):
        lines.append(f"<b>Port</b> {_text(port)}")

    evidence = finding.get("evidence")
    if evidence:
        lines.append(f"<b>Evidence</b> {_text(_clip(evidence, MAX_EVIDENCE))}")

    mitre = (
        finding.get("mitre_tag")
        or finding.get("mitre")
        or finding.get("technique")
    )
    if mitre:
        lines.append(f"<b>MITRE</b> {_text(mitre)}")

    geoip = finding.get("geoip")
    if geoip:
        lines.append(f"<b>GeoIP</b> {_text(geoip)}")

    if host:
        lines.append(f"<b>Host</b> {_text(host)}")

    timestamp = finding.get("timestamp")
    if timestamp:
        lines.append(f"<b>Time</b> {_text(timestamp)}")

    return _clip("\n".join(lines), MAX_TEXT)


def format_test_message() -> str:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    return (
        "🛡️ <b>VEIL SOC — Telegram alerts connected</b>\n"
        f"<b>Host</b> {_text(os.uname().nodename if hasattr(os, 'uname') else os.environ.get('COMPUTERNAME', 'windows-soc'))}\n"
        f"<b>Time</b> {_text(stamp)}\n"
        "This is a test message from the dashboard."
    )


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------
def _post_json(url: str, payload: dict, timeout: float) -> tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return True, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        try:
            detail = json.loads(detail).get("description", detail)
        except ValueError:
            pass
        return False, f"Telegram API error {exc.code}: {detail}"
    except Exception as exc:  # URLError, timeout, ...
        return False, f"{type(exc).__name__}: {exc}"


def send_message(config: dict, text: str, timeout: float = 10.0) -> tuple[bool, str | None]:
    token = str(config.get("bot_token") or "").strip()
    chat = str(config.get("chat_id") or "").strip()
    if not token or not chat:
        return False, "Telegram bot token or chat id is missing."

    url = f"{API_BASE}/bot{token}/sendMessage"
    payload = {
        "chat_id": chat,
        "text": text[:MAX_TEXT],
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    ok, body = _post_json(url, payload, timeout)
    if not ok:
        return False, body

    try:
        data = json.loads(body)
    except ValueError:
        return False, "Telegram returned a non-JSON response."
    if data.get("ok"):
        return True, None
    return False, str(data.get("description") or "Telegram rejected the message.")


def send_test(config: dict | None = None, timeout: float = 10.0) -> tuple[bool, str | None]:
    return send_message(config or load_config(), format_test_message(), timeout)


# ---------------------------------------------------------------------------
# De-duplicated HIGH alerts
# ---------------------------------------------------------------------------
def fingerprint(finding: dict) -> str:
    parts = [
        str(finding.get(key, ""))
        for key in ("check", "process_name", "port", "evidence", "timestamp")
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


def _state_path(path: str | None = None) -> str:
    return path or os.path.join(BASE_DIR, STATE_FILE)


def load_state(path: str | None = None) -> dict:
    data = _read_json(_state_path(path))
    if not isinstance(data, dict):
        data = {}
    data.setdefault("sent", [])
    data.setdefault("log", [])
    return data


def save_state(state: dict, path: str | None = None) -> None:
    target = _state_path(path)
    try:
        with open(target + ".tmp", "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2)
        os.replace(target + ".tmp", target)
    except OSError:
        pass  # alerting state is best-effort


def _log_entry(state: dict, finding: dict, ok: bool, error: str | None) -> None:
    state["log"].insert(
        0,
        {
            "at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "check": str(finding.get("check", "")),
            "process": str(finding.get("process_name", "")),
            "port": str(finding.get("port", "")),
            "ok": bool(ok),
            "error": (error or "")[:200],
        },
    )
    del state["log"][MAX_LOG_ENTRIES:]


def alert_new_high(
    findings: list[dict],
    config: dict | None = None,
    host: str | None = None,
    state_path: str | None = None,
    limit: int = 5,
    timeout: float = 10.0,
) -> dict:
    """Send Telegram alerts for HIGH findings not alerted before.

    Returns {"sent": n, "errors": [...], "already": n, "truncated": bool}.
    """
    cfg = config or load_config()
    state = load_state(state_path)
    already = set(state.get("sent", []))

    result = {"sent": 0, "errors": [], "already": 0, "truncated": False}

    for finding in findings:
        if str(finding.get("severity", "")).strip().upper() != "HIGH":
            continue
        marker = fingerprint(finding)
        if marker in already:
            result["already"] += 1
            continue
        if result["sent"] >= limit:
            result["truncated"] = True
            break

        ok, error = send_message(cfg, format_finding(finding, host=host), timeout=timeout)
        _log_entry(state, finding, ok, error)
        if ok:
            already.add(marker)
            result["sent"] += 1
        else:
            result["errors"].append(error or "unknown error")
            break  # a broken config should not be hammered

    state["sent"] = list(already)[-MAX_SENT_MEMORY:]
    save_state(state, state_path)
    return result
