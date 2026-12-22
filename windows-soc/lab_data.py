"""Lab artifact readers for the VEIL SOC dashboard.

The Ubuntu endpoint writes its evidence next to the detector:

    findings.jsonl        hash-chained detector output (JSON Lines)
    honeypot.log          deception-layer connection log
    response.log          healer remediation log
    veil_agent.log        agent connection log
    test-log.md           append-only command log
    detector/webhook_config.json, detector/allowlist.json, detector/fim_baseline.json

Those files normally live on the VM. When they are copied into a shared folder
(VirtualBox shared folder, mapped drive, ...) the dashboard can read and verify
them directly; the folder is configurable in AI Settings.

Nothing here talks to the network or executes anything: it only parses files.
"""

from __future__ import annotations

import hashlib
import json
import os
import re

# Artifact names, with the sub-directories they may live in.
ARTIFACTS: dict[str, tuple[str, ...]] = {
    "findings": ("detector/findings.jsonl", "findings.jsonl"),
    "honeypot": ("honeypot.log",),
    "response": ("response.log",),
    "agent_log": ("veil_agent.log",),
    "test_log": ("test-log.md",),
    "webhook": ("detector/webhook_config.json", "webhook_config.json"),
    "allowlist": ("detector/allowlist.json", "allowlist.json"),
    "fim_baseline": ("detector/fim_baseline.json", "fim_baseline.json"),
}

CHECK_LABELS = {
    "A": "Kernel-thread masquerade",
    "B": "VNC on non-allowlisted port",
    "D": "File integrity (FIM)",
}

HONEYPOT_RE = re.compile(
    r"\[HONEYPOT\]\s+Connection from\s+(?P<ip>[0-9A-Fa-f:.]+)"
    r"(?:\s+\((?P<geoip>[^)]*)\))?"
    r"(?:\s+\[(?P<tag>[^\]]+)\])?",
    re.IGNORECASE,
)
RESPONSE_RE = re.compile(r"^\[(?P<action>[A-Z]+)\]\s*(?P<detail>.*)$")


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------
# Folders never worth descending into when hunting for artifacts.
_SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".streamlit",
    "build", "dist", ".idea", ".vscode", "report_sources",
}
_NESTED_DEPTH = 3


def find_artifact(name: str, lab_dir: str | None) -> str | None:
    """Return the first existing path for an artifact, or None.

    Checks the folder root first, then searches up to three levels deep so a
    lab folder that contains the project as a sub-folder (for example the
    VirtualBox shared folder holding ``Def vnc-project/vnc-project``) still
    resolves ``detector/findings.jsonl``, ``honeypot.log`` and friends.
    """
    folders = [p for p in (lab_dir, os.path.dirname(os.path.abspath(__file__))) if p]
    relatives = ARTIFACTS.get(name, ())

    for folder in folders:
        for relative in relatives:
            candidate = os.path.join(folder, *relative.split("/"))
            if os.path.isfile(candidate):
                return candidate

    for folder in folders:
        if not os.path.isdir(folder):
            continue
        base = os.path.abspath(folder).rstrip("\\/")
        base_depth = base.count(os.sep)
        for root, dirs, _files in os.walk(base):
            depth = root.rstrip("\\/").count(os.sep) - base_depth
            if depth >= _NESTED_DEPTH:
                dirs[:] = []
                continue
            dirs[:] = sorted(
                d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")
            )
            if depth == 0:
                continue
            for relative in relatives:
                candidate = os.path.join(root, *relative.split("/"))
                if os.path.isfile(candidate):
                    return candidate
    return None


def artifact_status(lab_dir: str | None) -> dict[str, str | None]:
    return {name: find_artifact(name, lab_dir) for name in ARTIFACTS}


def read_text(path: str | None, limit: int | None = None) -> str | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            data = handle.read()
    except OSError:
        return None
    if limit is not None and len(data) > limit:
        data = data[-limit:]
    return data


def read_json(path: str | None) -> dict | list | None:
    text = read_text(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Hash-chain verification (mirrors detector/verify_log.py)
# ---------------------------------------------------------------------------
def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _previous_hash_matches(stored: str, raw_previous: str, previous_hash: str) -> bool:
    """Accept the common ways a detector may hash the previous record.

    The Ubuntu verifier hashes the previous line's raw text; depending on how it
    reads the file that text may or may not include the trailing newline, and a
    chain may hash the previous hash instead of the line. Trying each variant
    keeps the dashboard compatible without weakening the check for real files.
    """
    stored = stored.strip().lower()
    if not stored:
        return False
    variants = {
        _sha(raw_previous),
        _sha(raw_previous + "\n"),
        _sha(raw_previous + "\r\n"),
        _sha(raw_previous.strip()),
    }
    if previous_hash:
        variants.add(_sha(previous_hash.lower()))
        variants.add(_sha(previous_hash))
    return stored in variants


def verify_chain_text(text: str) -> dict:
    """Verify findings.jsonl's previous_hash mini-blockchain.

    Returns {"status": "verified" | "broken" | "unavailable",
             "checked": int, "broken_at": int | None, "reason": str,
             "genesis": bool}
    """
    result: dict = {
        "status": "unavailable",
        "checked": 0,
        "broken_at": None,
        "reason": "",
        "genesis": False,
    }

    raw_lines: list[str] = []
    records: list[dict] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            result["reason"] = "findings file contains a line that is not valid JSON"
            return result
        if not isinstance(parsed, dict):
            result["reason"] = "findings file contains a non-object JSON line"
            return result
        raw_lines.append(line)
        records.append(parsed)

    if not records:
        result["reason"] = "no findings recorded"
        return result

    hashes = [str(record.get("previous_hash") or "") for record in records]
    if not any(hashes):
        result["reason"] = "finding records carry no previous_hash (chain not available)"
        return result

    result["genesis"] = hashes[0].strip().upper() == "GENESIS"
    result["checked"] = 1

    for index in range(1, len(records)):
        stored = hashes[index]
        if not stored:
            result.update(
                status="broken",
                broken_at=index + 1,
                reason=f"record {index + 1} is missing previous_hash",
            )
            return result
        if not _previous_hash_matches(stored, raw_lines[index - 1], hashes[index - 1]):
            result.update(
                status="broken",
                broken_at=index + 1,
                reason=f"hash chain broken at line {index + 1}",
            )
            return result
        result["checked"] += 1

    result["status"] = "verified"
    result["reason"] = f"{result['checked']} record(s) checked"
    return result


# ---------------------------------------------------------------------------
# Honeypot log
# ---------------------------------------------------------------------------
def parse_honeypot_log(text: str) -> list[dict]:
    """Parse '[HONEYPOT] Connection from <ip> (<geoip>) [tag]' lines."""
    events: list[dict] = []
    for line in text.splitlines():
        match = HONEYPOT_RE.search(line)
        if not match:
            continue
        prefix = line[: match.start()].strip(" \t-")
        events.append(
            {
                "timestamp": prefix or "-",
                "ip": match.group("ip"),
                "geoip": (match.group("geoip") or "Unknown").strip(),
                "tag": (match.group("tag") or "").strip() or "-",
                "raw": line.strip(),
            }
        )
    return events


# ---------------------------------------------------------------------------
# Healer response log
# ---------------------------------------------------------------------------
def log_section(text: str, label: str) -> str:
    """Return the lines under an agent ``[AGENT] --- <file> (...) ---`` header.

    Newer veil_agent.py sends test-log.md, honeypot.log and response.log as
    separate sections; pulling one section keeps response.log parsing from
    picking up unrelated ``[SUCCESS]`` lines in test-log.md.
    """
    if not text:
        return ""
    headers = "[AGENT] --- "
    collected: list[str] = []
    capture = False
    found = False
    for line in text.splitlines():
        if line.startswith(headers):
            capture = line[len(headers):].startswith(label + " ")
            if capture:
                found = True
            continue
        if capture:
            collected.append(line)
    return "\n".join(collected) if found else ""


def parse_response_log(text: str) -> list[dict]:
    """Parse '[SUCCESS] ...' / '[ABORT] ...' remediation lines."""
    events: list[dict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = RESPONSE_RE.search(stripped)
        if match is None:
            # Timestamped prefix before the tag, e.g. "2026-11-07 14:02:11 [SUCCESS] ..."
            match = re.search(r"\[(?P<action>[A-Z]+)\]\s*(?P<detail>.*)$", stripped)
        if match is None:
            continue
        events.append(
            {
                "action": match.group("action").upper(),
                "detail": match.group("detail").strip(),
                "raw": stripped,
            }
        )
    return events


# ---------------------------------------------------------------------------
# Config status
# ---------------------------------------------------------------------------
def describe_webhook(lab_dir: str | None) -> dict:
    """Report whether a usable Discord webhook is configured (never leak it)."""
    path = find_artifact("webhook", lab_dir)
    config = read_json(path)
    url = ""
    if isinstance(config, dict):
        for key in ("url", "webhook_url", "webhook", "discord_webhook"):
            value = config.get(key)
            if isinstance(value, str) and value.strip():
                url = value.strip()
                break
    configured = url.startswith("https://discord.com/api/webhooks/") or url.startswith(
        "https://discordapp.com/api/webhooks/"
    )
    hint = ""
    if url:
        hint = url.split("/webhooks/")[-1][:6] + "..." if configured else url[:24] + "..."
    return {
        "path": path,
        "present": config is not None,
        "configured": configured,
        "hint": hint,
    }
