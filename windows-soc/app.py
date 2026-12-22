"""VEIL — Streamlit dashboard for the endpoint-findings detector.

Visualizes findings from a local ``findings_mock.jsonl`` (or the real
``findings.jsonl`` when present) and lets the operator trigger the AI
analysis of a selected finding. The AI path first tries to call
``run_inference.py`` live via subprocess (uses the fine-tuned LoRA model);
if that is unavailable or disabled, it falls back to a simulated verdict so
the demo never depends on the network or the GPU.
"""

import html
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

import mentor_brain

import generate_audio

import ws_handler

import lab_data

import telegram_alerts

# ---------------------------------------------------------------------------
# Paths & constants
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MOCK_FINDINGS = os.path.join(BASE_DIR, "findings_mock.jsonl")
REAL_FINDINGS = os.path.join(BASE_DIR, "findings.jsonl")
INFERENCE_SCRIPT = os.path.join(BASE_DIR, "run_inference.py")
ALARM_FILE = os.path.join(BASE_DIR, "alarm.wav")

ACCENT = "#6c5ce7"
ACCENT_HOVER = "#5a4bd1"
BG = "#1e1e2d"
SIDEBAR = "#151521"
CARD = "#2b2b40"
CARD_BORDER = "#34344c"
TEXT = "#ffffff"
MUTED = "#9a9ab0"

SEVERITY_COLORS = {
    "HIGH": "#e74c3c",
    "MEDIUM": "#f39c12",
    "LOW": "#2ecc71",
    "INFO": "#6c5ce7",
}

NAV_OPTIONS = ["Dashboard", "🧠 AI Mentor", "Honeypot", "🛠️ Remediation", "AI Settings"]

# Folder the Ubuntu VM's evidence files can be copied into (VirtualBox shared
# folder by default). Overridable in AI Settings or with VEIL_LAB_DIR.
SHARED_FOLDER = r"D:\Ubuntu\Ubuntu Shared Folder"

# How long the UI waits for a remote agent reply. veil_agent.py runs
# detector/detect.py synchronously and only answers afterwards; that scan walks
# /proc, appends findings and (before VEIL_SKIP_WEBHOOK) waits on Telegram HTTP
# calls, so a cold scan routinely needs 5-15 s. A 5 s window reported "did not
# return findings" while the reply was still in flight.
REMOTE_WAIT_TIMEOUT = 30.0

# Ensure the alarm sound exists (generated locally — no external audio files).
if not os.path.exists(ALARM_FILE):
    generate_audio.generate_alarm(ALARM_FILE)

st.set_page_config(
    page_title="VEIL SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Start the endpoint WebSocket server with the app. ws_handler keeps a
# process-wide singleton, so Streamlit reruns reuse the same listener.
AGENT_LINK = ws_handler.get_link()

# Lab artifact folder: env override, then the VirtualBox shared folder, then
# this project folder. Changeable at runtime from AI Settings.
if "lab_dir" not in st.session_state:
    st.session_state["lab_dir"] = next(
        (
            path
            for path in (os.environ.get("VEIL_LAB_DIR"), SHARED_FOLDER, BASE_DIR)
            if path and os.path.isdir(path)
        ),
        BASE_DIR,
    )

# Telegram alerting defaults to on when credentials are present (see AI Settings).
if "tg_enabled" not in st.session_state:
    st.session_state["tg_enabled"] = telegram_alerts.status(
        telegram_alerts.load_config([st.session_state.get("lab_dir")])
    )["configured"]

# ---------------------------------------------------------------------------
# Styling — dark "Football Manager"-style theme
# ---------------------------------------------------------------------------
CSS = f"""
<style>
/* Global background & text */
.stApp {{
    background-color: {BG};
    color: {TEXT};
}}
[data-testid="stHeader"] {{
    background: transparent;
}}
[data-testid="stToolbar"] {{
    background: transparent;
}}
.block-container {{
    padding-top: 1.5rem;
    padding-bottom: 2rem;
    max-width: 1200px;
}}

/* Sidebar */
[data-testid="stSidebar"] {{
    background-color: {SIDEBAR};
    border-right: 1px solid {CARD_BORDER};
}}
[data-testid="stSidebar"] * {{
    color: #e6e6f0;
}}

/* Brand block in sidebar */
.soc-brand {{
    padding: 0.25rem 0.6rem 0.9rem 0.6rem;
    border-bottom: 1px solid {CARD_BORDER};
    margin-bottom: 0.8rem;
}}
.soc-brand .title {{
    font-size: 1.15rem;
    font-weight: 800;
    color: {TEXT};
    letter-spacing: 0.02em;
}}
.soc-brand .tagline {{
    font-size: 0.75rem;
    color: {MUTED};
    margin-top: 0.15rem;
}}

/* Sidebar nav (radio) */
[data-testid="stSidebar"] label {{
    padding: 0.5rem 0.7rem;
    border-radius: 6px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 0.15s ease;
    width: 100%;
}}
[data-testid="stSidebar"] label:hover {{
    background-color: rgba(108, 92, 231, 0.15);
}}

/* Main header */
.soc-header h1 {{
    color: {TEXT};
    font-size: 2.1rem;
    font-weight: 800;
    margin: 0;
    letter-spacing: -0.01em;
}}
.soc-header .accent {{
    color: {ACCENT};
}}
.soc-header .subtitle {{
    color: {MUTED};
    font-size: 0.95rem;
    margin-top: 0.2rem;
}}
.soc-rule {{
    height: 3px;
    background: linear-gradient(90deg, {ACCENT}, transparent);
    border-radius: 2px;
    margin: 1rem 0 1.4rem 0;
}}

/* Metric / info cards */
.soc-card {{
    background-color: {CARD};
    border: 1px solid {CARD_BORDER};
    border-radius: 10px;
    padding: 1.1rem 1.3rem;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.35);
    min-height: 96px;
}}
.soc-card .label {{
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: {MUTED};
}}
.soc-card .value {{
    font-size: 2rem;
    font-weight: 800;
    color: {TEXT};
    margin-top: 0.25rem;
    line-height: 1.1;
}}
.soc-card .value.accent {{ color: {ACCENT}; }}
.soc-card .value.high {{ color: {SEVERITY_COLORS['HIGH']}; }}
.soc-card .value.ok {{ color: {SEVERITY_COLORS['LOW']}; }}
.soc-card .sub {{
    font-size: 0.78rem;
    color: {MUTED};
    margin-top: 0.35rem;
}}

/* Buttons */
[data-testid="stButton"] > button,
.stButton > button {{
    background-color: {ACCENT};
    color: {TEXT};
    border: none;
    border-radius: 6px;
    padding: 0.6rem 1.4rem;
    font-weight: 700;
    transition: background-color 0.15s ease;
}}
[data-testid="stButton"] > button:hover,
.stButton > button:hover {{
    background-color: {ACCENT_HOVER};
    color: {TEXT};
}}
[data-testid="stButton"] > button:focus,
.stButton > button:focus {{
    box-shadow: 0 0 0 2px rgba(108, 92, 231, 0.5);
    background-color: {ACCENT_HOVER};
    color: {TEXT};
}}

/* Section heading */
.soc-section {{
    color: {TEXT};
    font-size: 1.05rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin: 1.4rem 0 0.6rem 0;
}}
.soc-section::before {{
    content: "";
    display: inline-block;
    width: 8px;
    height: 8px;
    background: {ACCENT};
    border-radius: 2px;
    margin-right: 0.5rem;
}}

/* Expander (AI result) */
[data-testid="stExpander"] {{
    background-color: {CARD};
    border: 1px solid {CARD_BORDER};
    border-radius: 10px;
    overflow: hidden;
}}
[data-testid="stExpander"] summary {{
    color: {TEXT};
    font-weight: 600;
}}

/* MITRE badge */
.mitre-badge {{
    display: inline-block;
    background: {ACCENT};
    color: {TEXT};
    font-weight: 700;
    font-size: 0.85rem;
    padding: 0.3rem 0.8rem;
    border-radius: 999px;
    letter-spacing: 0.03em;
}}

/* Explanation block */
.explanation {{
    background: rgba(108, 92, 231, 0.12);
    border-left: 3px solid {ACCENT};
    border-radius: 4px;
    padding: 0.9rem 1.1rem;
    color: #e6e6f0;
    margin: 0.6rem 0 1rem 0;
    line-height: 1.55;
}}

/* Proposed rule block */
.rule-block {{
    background: #1b1b28;
    border: 1px solid {CARD_BORDER};
    border-radius: 6px;
    padding: 0.8rem 1rem;
    font-family: 'Cascadia Code', 'Consolas', monospace;
    font-size: 0.85rem;
    color: #d0d0e0;
    white-space: pre-wrap;
}}

/* Dataframe */
[data-testid="stDataFrame"] {{
    border: 1px solid {CARD_BORDER};
    border-radius: 10px;
    overflow: hidden;
}}

/* Selectbox */
[data-testid="stSelectbox"] div[data-baseweb="select"] > div {{
    background-color: {CARD};
    border-color: {CARD_BORDER};
}}

/* Remote agent status */
.status-pill {{
    display: flex;
    align-items: center;
    gap: 0.55rem;
    background: #1b1b28;
    border: 1px solid {CARD_BORDER};
    border-radius: 8px;
    padding: 0.55rem 0.75rem;
    font-size: 0.85rem;
    font-weight: 700;
    letter-spacing: 0.02em;
    color: {TEXT};
}}
.status-dot {{
    width: 9px;
    height: 9px;
    border-radius: 50%;
    flex: 0 0 auto;
}}
.status-dot.on {{
    background: {SEVERITY_COLORS['LOW']};
    box-shadow: 0 0 8px {SEVERITY_COLORS['LOW']};
}}
.status-dot.off {{
    background: {SEVERITY_COLORS['HIGH']};
    box-shadow: 0 0 8px {SEVERITY_COLORS['HIGH']};
}}
.ws-meta {{
    font-size: 0.72rem;
    color: {MUTED};
    margin-top: 0.35rem;
    font-family: 'Cascadia Code', 'Consolas', monospace;
    overflow-wrap: anywhere;
}}

/* Detector coverage chips */
.check-strip {{
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    margin: 0.2rem 0 1rem 0;
}}
.check-chip {{
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    background: #1b1b28;
    border: 1px solid {CARD_BORDER};
    border-radius: 999px;
    padding: 0.3rem 0.75rem;
    font-size: 0.75rem;
    color: {MUTED};
}}
.check-chip b {{
    color: {TEXT};
    font-weight: 700;
}}
.check-count {{
    background: {ACCENT};
    color: {TEXT};
    border-radius: 999px;
    padding: 0 0.45rem;
    font-weight: 700;
    font-size: 0.72rem;
}}
.status-dot.idle {{
    background: {MUTED};
    box-shadow: none;
}}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def load_findings(path: str) -> list[dict]:
    """Read a newline-delimited JSON file into a list of dicts."""
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def resolve_findings_file(lab_dir: str | None = None) -> tuple[str, bool]:
    """Prefer real detector output (project folder, then lab folder), else mock."""
    candidates = [REAL_FINDINGS]
    lab_findings = lab_data.find_artifact("findings", lab_dir)
    if lab_findings:
        candidates.append(lab_findings)
    if lab_dir:
        # Flat findings.jsonl in the lab folder is still accepted as fallback.
        candidates.append(os.path.join(lab_dir, "detector", "findings.jsonl"))
        candidates.append(os.path.join(lab_dir, "findings.jsonl"))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate, True
    return MOCK_FINDINGS, False


def findings_to_frame(findings: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(findings)
    preferred = [
        "timestamp", "check", "severity", "pid", "process_name",
        "port", "evidence", "geoip", "previous_hash",
    ]
    cols = [c for c in preferred if c in df.columns]
    cols += [c for c in df.columns if c not in preferred]
    frame = df[cols]
    # Keep Arrow happy: mixed-type columns (e.g. port 45001 vs "-") become text,
    # and missing text values show a dash instead of "None".
    for column in frame.columns:
        if frame[column].dtype != object:
            continue
        types = {type(value) for value in frame[column].dropna()}
        if len(types) > 1:
            frame[column] = frame[column].astype(str).replace("None", "-")
        else:
            frame[column] = frame[column].where(frame[column].notna(), "-")
    return frame


def style_severity(val):
    color = SEVERITY_COLORS.get(str(val).upper(), "#555566")
    return f"background-color: {color}; color: #ffffff; font-weight: 700;"


def metric_card(label: str, value: str, value_class: str = "", sub: str = "") -> str:
    return (
        f'<div class="soc-card">'
        f'<div class="label">{label}</div>'
        f'<div class="value {value_class}">{value}</div>'
        f'<div class="sub">{sub}</div>'
        f"</div>"
    )


def inference_payload(finding: dict) -> dict:
    """Subset the finding to the fields the model was trained on."""
    return {k: finding[k] for k in ("check", "process_name", "port", "evidence") if k in finding}


def run_live_inference(finding: dict) -> tuple[dict | None, str | None]:
    """Call run_inference.py in-process via subprocess and parse its JSON."""
    payload = inference_payload(finding)
    arg = json.dumps(payload)
    try:
        proc = subprocess.run(
            [sys.executable, INFERENCE_SCRIPT, arg],
            capture_output=True,
            text=True,
            timeout=600,
            cwd=BASE_DIR,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return None, "Live model inference timed out (600s)."
    except OSError as exc:
        return None, f"Could not launch run_inference.py: {exc}"

    if proc.returncode != 0:
        detail = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
        return None, f"run_inference.py failed:\n{detail}"

    out = (proc.stdout or "").strip()
    try:
        return json.loads(out), None
    except json.JSONDecodeError:
        return None, f"Could not parse model output as JSON:\n{out}"


def simulated_inference(finding: dict) -> dict:
    """Deterministic mock verdict, mirroring the model's output schema."""
    process = finding.get("process_name", "unknown")
    port = finding.get("port", "?")
    evidence = str(finding.get("evidence", ""))

    if process == "kworker" and "socket" in evidence.lower():
        return {
            "explanation": (
                "The process 'kworker' masquerades as a kernel thread (MITRE T1036) "
                "but violates kernel-thread invariants: it owns a listening socket on "
                "port 45001, has a real executable at /usr/local/bin/kworker, and its "
                "parent is PID 2512 rather than 2 (kthreadd). The listening socket "
                "indicates remote access software (MITRE T1219)."
            ),
            "proposed_rule": (
                "Alert if a process whose comm matches a kernel-thread pattern owns a "
                "listening socket, or has a non-empty /proc/<pid>/exe, or has PPID != 2."
            ),
            "mitre_tag": "T1036, T1219",
        }
    return {
        "explanation": (
            f"Process '{process}' was flagged because it binds port {port} with "
            f"evidence: '{evidence}'. This deviates from the expected baseline for "
            "this host and warrants review (MITRE T1078)."
        ),
        "proposed_rule": (
            f"Alert if process '{process}' listens on port {port} outside the "
            "approved service baseline."
        ),
        "mitre_tag": "T1078",
    }


def run_analysis(finding: dict, live: bool) -> tuple[dict, str, bool]:
    """Run AI analysis; returns (result, note, simulated_flag)."""
    if live:
        with st.spinner("Running live model inference (loading LoRA adapter)..."):
            result, err = run_live_inference(finding)
        if result is not None:
            return result, "Live model", False
        return simulated_inference(finding), f"Live model unavailable — simulated fallback.\n{err}", True
    return simulated_inference(finding), "Simulated", True


# ---------------------------------------------------------------------------
# Remote endpoint (WebSocket agent)
# ---------------------------------------------------------------------------
def fmt_time(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "-"


def telegram_config() -> dict:
    """Telegram credentials: env vars, .streamlit/secrets.toml, or config JSON."""
    return telegram_alerts.load_config([st.session_state.get("lab_dir")])


def safe(value) -> str:
    """Escape agent-supplied text before it is embedded in an HTML block."""
    return html.escape(str(value), quote=True)


@st.fragment(run_every=2.0)
def render_agent_status(link: ws_handler.AgentLink) -> None:
    """Live connection badge; refreshes on its own so a new agent shows up."""
    status = link.status()

    if status["server_error"]:
        st.markdown(
            '<div class="status-pill"><span class="status-dot off"></span>Server Error</div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            f'<div class="ws-meta">{safe(status["server_error"])}</div>',
            unsafe_allow_html=True,
        )
        return

    if not status["listening"]:
        st.markdown(
            '<div class="status-pill"><span class="status-dot off"></span>Server Offline</div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            f'<div class="ws-meta">port {status["port"]} is not open - check the launcher log</div>',
            unsafe_allow_html=True,
        )
        return

    if status["connected"]:
        dot, label = "on", "Agent Connected"
        detail = safe(status["peer"] or "unknown")
        info = status.get("agent") or {}
        host = info.get("host") or info.get("hostname")
        if host:
            detail = f"{safe(host)} @ {detail}"
    else:
        dot, label = "off", "Agent Offline"
        detail = f"listening on 0.0.0.0:{status['port']}"

    st.markdown(
        f'<div class="status-pill"><span class="status-dot {dot}"></span>{label}</div>'
        f'<div class="ws-meta">{detail}</div>',
        unsafe_allow_html=True,
    )


def _ts_key(row: dict) -> datetime:
    raw = str(row.get("timestamp", "")).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def sort_findings_newest(rows: list[dict]) -> list[dict]:
    """Newest timestamp first, so freshly detected findings sit at the top."""
    return sorted(rows, key=_ts_key, reverse=True)


def finding_key(row: dict) -> tuple:
    """Stable identity of a finding, ignoring its per-scan timestamp/hash."""
    return (
        row.get("check"),
        row.get("pid"),
        row.get("process_name"),
        row.get("port"),
        row.get("file"),
        row.get("evidence"),
    )


def dedupe_findings(rows: list) -> list[dict]:
    """Collapse repeated findings from repeated auto-scans.

    The endpoint detector appends a fresh record every time it runs, so polling
    it every few seconds produces one identical finding per scan (same check,
    PID, port and evidence, only the timestamp and hash differ). Keep the LATEST
    record per identity so the feed shows the newest detection time while the
    row count stays stable.
    """
    latest: dict[tuple, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        latest[finding_key(row)] = row
    return list(latest.values())


def maybe_alert_high(link: ws_handler.AgentLink, rows: list[dict]) -> None:
    """Send Telegram alerts for newly seen HIGH findings (de-duplicated)."""
    if not rows or not st.session_state.get("tg_enabled"):
        return
    alerted = st.session_state.setdefault("remote_findings_alerted", set())
    fresh = [row for row in rows if finding_key(row) not in alerted]
    if not fresh:
        return
    status = link.status()
    result = telegram_alerts.alert_new_high(
        fresh,
        telegram_config(),
        host=(status.get("agent") or {}).get("host"),
    )
    for row in fresh:
        alerted.add(finding_key(row))
    if result["sent"]:
        st.session_state["tg_flash"] = (
            "success", f"Telegram: sent {result['sent']} alert(s)."
        )
    elif result["errors"]:
        st.session_state["tg_flash"] = ("error", f"Telegram: {result['errors'][0]}")


def sync_remote(link: ws_handler.AgentLink) -> bool:
    """Pull new agent snapshots into session_state; True when content changed.

    Scans run every few seconds, so sequence numbers bump even when the
    evidence is identical. Compare content (signatures) before touching the UI
    so the dashboard only reruns when findings or logs actually changed.
    """
    changed = False

    f_seq, findings_data, f_updated = link.snapshot("findings")
    if f_seq and f_seq != st.session_state.get("remote_findings_seq"):
        st.session_state["remote_findings_seq"] = f_seq
        rows = dedupe_findings(findings_data) if isinstance(findings_data, list) else []
        if rows:
            signature = json.dumps(rows, sort_keys=True, default=str)
            if signature != st.session_state.get("remote_findings_sig"):
                st.session_state["remote_findings_sig"] = signature
                st.session_state["remote_findings"] = rows
                st.session_state["remote_findings_meta"] = {
                    "peer": link.status().get("peer") or "agent",
                    "at": f_updated,
                }
                st.session_state["remote_findings_raw"] = link.raw("findings")
                maybe_alert_high(link, rows)
                changed = True

    l_seq, logs_data, l_updated = link.snapshot("logs")
    if l_seq and l_seq != st.session_state.get("remote_logs_seq"):
        st.session_state["remote_logs_seq"] = l_seq
        if logs_data and logs_data != st.session_state.get("remote_logs_sig"):
            st.session_state["remote_logs_sig"] = logs_data
            st.session_state["remote_logs"] = logs_data
            st.session_state["remote_logs_meta"] = {
                "peer": link.status().get("peer") or "agent",
                "at": l_updated,
            }
            changed = True

    return changed


def lab_signature() -> tuple:
    """(path, mtime, size) for every known lab artifact — detects file updates."""
    lab_dir = st.session_state.get("lab_dir")
    signature = []
    for name in lab_data.ARTIFACTS:
        path = lab_data.find_artifact(name, lab_dir)
        if not path:
            continue
        try:
            stat = os.stat(path)
        except OSError:
            continue
        signature.append((path, stat.st_mtime_ns, stat.st_size))
    return tuple(signature)


@st.fragment(run_every=2.0)
def auto_refresh(link: ws_handler.AgentLink) -> None:
    """Keep the dashboard live: auto-pull agent findings/logs and rerun on change."""
    changed = sync_remote(link)
    signature = lab_signature()
    if signature != st.session_state.get("lab_signature"):
        st.session_state["lab_signature"] = signature
        changed = True
    if changed:
        st.rerun(scope="app")


def require_agent(link: ws_handler.AgentLink) -> dict | None:
    status = link.status()
    if status["connected"]:
        return status
    if status["server_error"]:
        st.error(status["server_error"])
    else:
        st.warning("No endpoint agent is connected. Start veil_agent.py on the Ubuntu VM.")
    return None


def run_remote_ping(link: ws_handler.AgentLink) -> None:
    """Send 'ping'; the agent answers 'pong' (health check)."""
    status = require_agent(link)
    if status is None:
        return

    seq, _, _ = link.snapshot("pong")
    ok, err = link.send("ping")
    if not ok:
        st.error(f"Could not send 'ping': {err}")
        return

    with st.spinner("Pinging agent..."):
        data, updated = link.wait_for("pong", seq, timeout=5.0)
    if data is None:
        st.error("No pong within 5 seconds (the agent may not implement 'ping').")
        return
    st.success(f"Agent pong received at {fmt_time(updated)}.")


def run_remote_scan(link: ws_handler.AgentLink) -> None:
    """Send 'scan', wait up to 5s for findings, then refresh the dashboard."""
    status = require_agent(link)
    if status is None:
        return

    seq, _, _ = link.snapshot("findings")
    logs_seq, _, _ = link.snapshot("logs")
    ok, err = link.send("scan")
    if not ok:
        st.error(f"Could not send 'scan': {err}")
        return

    with st.spinner(f"Waiting up to {REMOTE_WAIT_TIMEOUT:.0f}s for the endpoint scan..."):
        data, updated = link.wait_for("findings", seq, timeout=REMOTE_WAIT_TIMEOUT)
    if data is None:
        # Distinguish "no reply" from "the agent answered with text instead of
        # findings" (e.g. detect.py failed on the VM and it returned an error
        # string), which ws_handler files under 'logs'.
        l_seq, logs, _ = link.snapshot("logs")
        if l_seq > logs_seq and logs:
            first = str(logs).strip().splitlines()[0][:300]
            st.error(
                "The agent replied, but not with findings: "
                f"{first}\n\n"
                "That text is detect.py's output — run `python3 detector/detect.py` "
                "on the VM to see the real error."
            )
        else:
            st.error(
                f"No reply from the agent within {REMOTE_WAIT_TIMEOUT:.0f}s. "
                "Check `tail -f veil_agent.log` on the VM and that the dashboard "
                "is still listening on 8765."
            )
        return

    rows = dedupe_findings(data) if isinstance(data, list) else data
    st.session_state["remote_findings"] = rows
    st.session_state["remote_findings_seq"] = link.snapshot("findings")[0]
    if isinstance(rows, list):
        st.session_state["remote_findings_sig"] = json.dumps(rows, sort_keys=True, default=str)
    st.session_state["remote_findings_meta"] = {"peer": status["peer"], "at": updated}
    st.session_state["remote_findings_raw"] = link.raw("findings")

    # Alert the analyst for newly seen HIGH findings (Telegram, de-duplicated).
    maybe_alert_high(link, st.session_state["remote_findings"] or [])

    st.rerun()


def run_remote_logs(link: ws_handler.AgentLink) -> None:
    """Send 'logs', wait up to 5s for output, then refresh the dashboard."""
    status = require_agent(link)
    if status is None:
        return

    seq, _, _ = link.snapshot("logs")
    ok, err = link.send("logs")
    if not ok:
        st.error(f"Could not send 'logs': {err}")
        return

    with st.spinner(f"Waiting up to {REMOTE_WAIT_TIMEOUT:.0f}s for endpoint logs..."):
        data, updated = link.wait_for("logs", seq, timeout=REMOTE_WAIT_TIMEOUT)
    if data is None:
        st.error(
            f"The agent did not return logs within {REMOTE_WAIT_TIMEOUT:.0f}s — "
            "check `tail -f veil_agent.log` on the VM."
        )
        return

    st.session_state["remote_logs"] = data
    st.session_state["remote_logs_seq"] = link.snapshot("logs")[0]
    st.session_state["remote_logs_sig"] = data
    st.session_state["remote_logs_meta"] = {"peer": status["peer"], "at": updated}
    st.rerun()


# ---------------------------------------------------------------------------
# Detector coverage, log integrity, lab artifacts
# ---------------------------------------------------------------------------
def check_key(finding: dict) -> str:
    return str(finding.get("check", "")).strip().upper()[:1]


def render_check_strip(findings: list[dict]) -> None:
    """Show which detector checks fired and how often (A / B / D)."""
    counts = {key: 0 for key in ("A", "B", "D")}
    for finding in findings:
        key = check_key(finding)
        if key in counts:
            counts[key] += 1
    chips = "".join(
        f'<span class="check-chip"><b>Check {key}</b> {lab_data.CHECK_LABELS[key]}'
        f'<span class="check-count">{counts[key]}</span></span>'
        for key in ("A", "B", "D")
    )
    st.markdown(f'<div class="check-strip">{chips}</div>', unsafe_allow_html=True)


def integrity_report(findings_path: str, remote_raw: str | None) -> dict:
    """Verify the findings hash chain, preferring the verbatim agent payload."""
    text = remote_raw if remote_raw else lab_data.read_text(findings_path)
    if not text:
        return {
            "status": "unavailable",
            "checked": 0,
            "broken_at": None,
            "reason": "no findings file available to verify",
            "genesis": False,
        }
    return lab_data.verify_chain_text(text)


def render_integrity(report: dict) -> None:
    status = report.get("status")
    if status == "verified":
        dot = "on"
        label = f"Log integrity verified · {report.get('checked', 0)} record(s)"
    elif status == "broken":
        dot = "off"
        label = f"Hash chain broken at line {report.get('broken_at')}"
    else:
        dot = "idle"
        label = "Integrity check unavailable"

    st.markdown(
        f'<div class="status-pill"><span class="status-dot {dot}"></span>{label}</div>',
        unsafe_allow_html=True,
    )
    if status != "verified":
        st.caption(report.get("reason", ""))
    elif not report.get("genesis", True):
        st.caption("Chain verifies but does not start at GENESIS (log rotated or truncated).")


def lab_upload(label: str, key: str) -> str | None:
    """Fallback for when the VM's log cannot be copied to the lab folder."""
    uploaded = st.file_uploader(label, type=["log", "txt", "jsonl", "json"], key=key)
    if uploaded is None:
        return None
    return uploaded.read().decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
findings_file, using_real = resolve_findings_file(st.session_state.get("lab_dir"))
findings = sort_findings_newest(load_findings(findings_file))

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    logo_path = os.path.join(BASE_DIR, "logo.png")
    if os.path.exists(logo_path):
        st.image(logo_path, width="stretch")
    st.markdown(
        '<div class="soc-brand">'
        '<div class="title">V.E.I.L. SOC</div>'
        '<div class="tagline">VNC Endpoint Invariant Logic</div>'
        "</div>",
        unsafe_allow_html=True,
    )
    page = st.radio(
        "Navigation",
        NAV_OPTIONS,
        label_visibility="collapsed",
        key="nav",
    )

    # -- Remote endpoint ------------------------------------------------
    st.markdown(
        '<div class="soc-section" style="font-size:0.78rem;margin-top:1.1rem;">'
        "Remote Endpoint</div>",
        unsafe_allow_html=True,
    )
    render_agent_status(AGENT_LINK)
    auto_refresh(AGENT_LINK)

    if st.button("Test Connection", use_container_width=True, key="btn_remote_ping"):
        run_remote_ping(AGENT_LINK)
    if st.button("Run Remote Scan", use_container_width=True, key="btn_remote_scan"):
        run_remote_scan(AGENT_LINK)
    if st.button("Fetch Live Logs", use_container_width=True, key="btn_remote_logs"):
        run_remote_logs(AGENT_LINK)

    if st.session_state.get("remote_findings") or st.session_state.get("remote_logs"):
        if st.button("Clear Remote Data", use_container_width=True, key="btn_remote_clear"):
            for key in (
                "remote_findings", "remote_findings_meta", "remote_findings_raw",
                "remote_findings_seq", "remote_findings_sig", "remote_logs",
                "remote_logs_meta", "remote_logs_seq", "remote_logs_sig",
                "remote_findings_alerted",
            ):
                st.session_state.pop(key, None)
            st.rerun()

    # One-shot feedback from the last remote scan (e.g. Telegram alerts sent).
    flash = st.session_state.pop("tg_flash", None)
    if flash:
        kind, message = flash
        if kind == "success":
            st.success(message)
        elif kind == "error":
            st.error(message)
        else:
            st.info(message)

    st.markdown(
        f'<div class="ws-meta">agent connects to ws://&lt;windows-ip&gt;:{ws_handler.DEFAULT_PORT}'
        " &middot; allow TCP 8765 in Windows Firewall</div>",
        unsafe_allow_html=True,
    )

# ---------------------------------------------------------------------------
# Data (remote scan results override the local feed for this session)
# ---------------------------------------------------------------------------
remote_findings = st.session_state.get("remote_findings") or []
remote_meta = st.session_state.get("remote_findings_meta") or {}
if remote_findings:
    findings = sort_findings_newest(remote_findings)

df = findings_to_frame(findings)
total_alerts = len(findings)
high_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH")

# ---------------------------------------------------------------------------
# Pages (driven by the sidebar navigation radio)
# ---------------------------------------------------------------------------
if page == "Dashboard":
    # Header
    st.markdown(
        '<div class="soc-header">'
        '<h1><span class="accent">VEIL:</span> Security Operations Center</h1>'
        '<div class="subtitle">Real-time monitoring and AI triage of endpoint findings</div>'
        "</div>"
        '<div class="soc-rule"></div>',
        unsafe_allow_html=True,
    )

    # Metrics row
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(metric_card("Total Alerts", str(total_alerts), "accent", "all severity levels"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("High Severity", str(high_count), "high", "requires immediate triage"), unsafe_allow_html=True)
    with c3:
        ai_status = "Online" if using_real else "Demo"
        ai_class = "ok" if using_real else "accent"
        st.markdown(metric_card("AI Status", ai_status, ai_class, "local LoRA model"), unsafe_allow_html=True)

    # Detector coverage: which checks fired (A kernel masquerade, B VNC port, D FIM)
    render_check_strip(findings)

    # Findings table
    st.markdown('<div class="soc-section">Findings Feed</div>', unsafe_allow_html=True)
    if remote_findings:
        st.caption(
            f"Remote endpoint scan · {len(remote_findings)} finding(s) from "
            f"{remote_meta.get('peer', 'agent')} at {fmt_time(remote_meta.get('at', 0.0))}"
        )
    else:
        source_note = f"Reading from {os.path.basename(findings_file)}"
        if using_real:
            source_note += " (live detector output)"
        else:
            source_note += " (mock data — no VM/network needed)"
        st.caption(source_note)

    # Tamper-evident logging: verify the previous_hash chain before showing rows
    remote_raw = st.session_state.get("remote_findings_raw") if remote_findings else None
    render_integrity(integrity_report(findings_file, remote_raw))

    if df.empty:
        st.info("No findings recorded yet.")
    else:
        styled = df.style.map(style_severity, subset=["severity"]) if "severity" in df.columns else df.style
        st.dataframe(styled, width="stretch", hide_index=True)

    # Live logs fetched from the agent (terminal view)
    remote_logs = st.session_state.get("remote_logs")
    if remote_logs:
        logs_meta = st.session_state.get("remote_logs_meta") or {}
        st.markdown('<div class="soc-section">Remote Agent Logs</div>', unsafe_allow_html=True)
        st.caption(
            f"{logs_meta.get('peer', 'agent')} · fetched at "
            f"{fmt_time(logs_meta.get('at', 0.0))}"
        )
        if "[AGENT] ---" not in str(remote_logs):
            st.caption(
                "Legacy agent output (test-log.md command history only). Copy the "
                "updated veil_agent.py to the VM for live honeypot/response logs."
            )
        st.code(remote_logs, language=None)

    # AI analysis action
    if findings:
        st.markdown('<div class="soc-section">AI Triage</div>', unsafe_allow_html=True)

        labels = [
            f"#{i} {f.get('process_name', '?')} (port {f.get('port', '?')}) — {f.get('severity', '?')}"
            for i, f in enumerate(findings)
        ]
        selected_idx = st.selectbox("Select finding to analyze", range(len(findings)), format_func=lambda i: labels[i])
        selected = findings[selected_idx]

        if st.button("Run AI Analysis", type="primary"):
            live = st.session_state.get("live_model", False)
            result, note, simulated = run_analysis(selected, live)

            mode_badge = "SIMULATED" if simulated else "LIVE MODEL"
            st.markdown(f'<span class="mitre-badge">MITRE ATT&amp;CK: {result.get("mitre_tag", "Unknown")}</span>', unsafe_allow_html=True)
            st.markdown(f'<div class="explanation"><strong>Explanation</strong><br>{result.get("explanation", "")}</div>', unsafe_allow_html=True)
            st.markdown('<div class="rule-block"><strong>Proposed rule</strong>\n' + str(result.get("proposed_rule", "")) + "</div>", unsafe_allow_html=True)
            st.caption(f"Source: {note} · {mode_badge}")

            with st.expander("Raw model output (JSON)"):
                st.code(json.dumps(result, indent=2, ensure_ascii=False), language="json")

            # Auditory alert for non-trivial findings — plays the siren for
            # HIGH and MEDIUM severity (rendered after the AI response, so
            # autoplay never blocks the UI).
            if str(selected.get("severity", "")).upper() in ("HIGH", "MEDIUM"):
                st.audio(ALARM_FILE, format="audio/wav", autoplay=True)

elif page == "🧠 AI Mentor":
    st.markdown(
        '<div class="soc-header"><h1><span class="accent">VEIL</span> AI Mentor</h1>'
        '<div class="subtitle">Ask me about hVNC, kernel threads, or MITRE ATT&amp;CK</div></div>'
        '<div class="soc-rule"></div>',
        unsafe_allow_html=True,
    )

    if "messages" not in st.session_state:
        st.session_state.messages = [
            {
                "role": "assistant",
                "content": (
                    "Hi, I'm VEIL, your cybersecurity mentor. Ask me anything — "
                    "try 'What is a hidden VNC?' or 'What is a kernel thread?'"
                ),
            }
        ]

    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    if prompt := st.chat_input("Ask your cybersecurity mentor..."):
        st.session_state.messages.append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        history = st.session_state.messages[:-1]
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                reply, source = mentor_brain.mentor_reply(prompt, history)
            st.markdown(reply)
        st.session_state.messages.append({"role": "assistant", "content": reply})
        if source == "fast":
            st.caption("instant fast-path response")

elif page == "Honeypot":
    st.markdown(
        '<div class="soc-header"><h1>Honeypot <span class="accent">Telemetry</span></h1>'
        '<div class="subtitle">Decoy VNC sensor on port 5900 — connection attempts and GeoIP</div></div>'
        '<div class="soc-rule"></div>',
        unsafe_allow_html=True,
    )

    lab_dir = st.session_state.get("lab_dir") or BASE_DIR
    log_path = lab_data.find_artifact("honeypot", lab_dir)
    log_text = lab_data.read_text(log_path)

    # Live agent logs may carry honeypot.log lines straight from the VM.
    remote_logs = st.session_state.get("remote_logs") or ""
    remote_section = lab_data.log_section(remote_logs, "honeypot.log")
    remote_honeypot = lab_data.parse_honeypot_log(remote_section or remote_logs) if remote_logs else []

    uploader = st.expander("Load a different log") if (log_text or remote_honeypot) else st.container()
    with uploader:
        uploaded_text = lab_upload("Upload honeypot.log from the Ubuntu VM", "hp_upload")
    if uploaded_text is not None:
        log_text = uploaded_text
        log_path = "uploaded file"

    if not log_text and not remote_honeypot:
        st.info(
            "No honeypot.log found. Start the deception layer on the Ubuntu VM "
            "(it mimics a real VNC server and accepts any password), then copy its log here."
        )
        st.code("cd ~/vnc-project\npython3 detector/honeypot.py", language="bash")
        st.caption(f"Looked in: {lab_dir}")
        st.caption("Change the folder in AI Settings, or use the upload field above.")
    else:
        file_events = lab_data.parse_honeypot_log(log_text) if log_text else []
        events = list(file_events)
        seen_raw = {event["raw"] for event in events}
        for event in remote_honeypot:
            if event["raw"] not in seen_raw:
                events.append(event)
                seen_raw.add(event["raw"])
        events.sort(key=lambda event: event["timestamp"], reverse=True)
        unique_ips = {event["ip"] for event in events}

        c1, c2 = st.columns(2)
        with c1:
            st.markdown(
                metric_card("Connections", str(len(events)), "accent", "RFB handshakes logged"),
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                metric_card("Unique Sources", str(len(unique_ips)), "", "distinct attacker IPs"),
                unsafe_allow_html=True,
            )

        st.markdown('<div class="soc-section">Connection Log</div>', unsafe_allow_html=True)
        if events:
            last = events[0]
            st.caption(
                f"Last connection: {last['timestamp']} from {last['ip']} ({last['geoip']})"
            )
            frame = pd.DataFrame(events)[["timestamp", "ip", "geoip", "tag"]].rename(
                columns={
                    "timestamp": "Timestamp (UTC)",
                    "ip": "Source IP",
                    "geoip": "GeoIP",
                    "tag": "Tag",
                }
            )
            st.dataframe(frame.head(200), width="stretch", hide_index=True)
        else:
            st.warning(
                "The log exists but no '[HONEYPOT] Connection from ...' lines were found."
            )

        with st.expander("Raw honeypot.log (last 4000 characters)"):
            st.code((log_text or remote_logs)[-4000:], language=None)
        source_label = log_path or "live agent logs"
        if log_path and os.path.isfile(log_path):
            try:
                stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(log_path)))
                source_label += f" (file last modified {stamp})"
            except OSError:
                pass
        if remote_honeypot:
            source_label += " + live agent logs"
        st.caption(f"Source: {source_label}")

elif page == "🛠️ Remediation":
    st.markdown(
        '<div class="soc-header"><h1>Human-in-the-loop <span class="accent">Remediation</span></h1>'
        '<div class="subtitle">Healer actions recorded on the endpoint — explicit consent before any kill</div></div>'
        '<div class="soc-rule"></div>',
        unsafe_allow_html=True,
    )

    lab_dir = st.session_state.get("lab_dir") or BASE_DIR

    high = [item for item in findings if str(item.get("severity", "")).upper() == "HIGH"]
    st.markdown('<div class="soc-section">Latest High-Severity Finding</div>', unsafe_allow_html=True)
    if high:
        latest = sort_findings_newest(high)[0]
        st.markdown(
            f'<div class="explanation"><strong>Check {safe(latest.get("check", "?"))} — '
            f'{safe(latest.get("process_name", "?"))}</strong><br>'
            f'PID {safe(latest.get("pid", "?"))} · port {safe(latest.get("port", "?"))} · '
            f'{safe(latest.get("timestamp", ""))}<br>{safe(latest.get("evidence", ""))}</div>',
            unsafe_allow_html=True,
        )
    else:
        st.caption("No HIGH-severity finding in the current feed.")

    response_path = lab_data.find_artifact("response", lab_dir)
    response_text = lab_data.read_text(response_path)
    remote_logs = st.session_state.get("remote_logs") or ""
    remote_response = lab_data.parse_response_log(
        lab_data.log_section(remote_logs, "response.log")
    )
    uploader = st.expander("Load a different log") if (response_text or remote_response) else st.container()
    with uploader:
        uploaded_text = lab_upload("Upload response.log from the Ubuntu VM", "resp_upload")
    if uploaded_text is not None:
        response_text = uploaded_text
        response_path = "uploaded file"

    st.markdown('<div class="soc-section">Healer Response Log</div>', unsafe_allow_html=True)
    if not response_text and not remote_response:
        st.info(
            "No response.log yet. Remediation runs on the endpoint via detector/healer.py "
            "and requires an explicit 'y' confirmation before anything is killed."
        )
        st.caption(f"Looked in: {lab_dir}")
    else:
        events = lab_data.parse_response_log(response_text) if response_text else []
        seen_raw = {event["raw"] for event in events}
        for event in remote_response:
            if event["raw"] not in seen_raw:
                events.append(event)
                seen_raw.add(event["raw"])
        events.reverse()
        successes = sum(1 for event in events if event["action"] == "SUCCESS")
        aborts = sum(1 for event in events if event["action"] == "ABORT")

        c1, c2 = st.columns(2)
        with c1:
            st.markdown(
                metric_card("Remediations", str(successes), "ok", "processes terminated"),
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                metric_card("Aborted", str(aborts), "", "cancelled by the operator"),
                unsafe_allow_html=True,
            )

        if events:
            frame = pd.DataFrame(events)[["action", "detail"]].rename(
                columns={"action": "Result", "detail": "Detail"}
            )
            st.dataframe(frame.tail(100), width="stretch", hide_index=True)
        else:
            st.warning("The log exists but no [SUCCESS]/[ABORT] lines were found.")

        with st.expander("Raw response.log"):
            st.code((response_text or remote_logs)[-4000:], language=None)
        st.caption(f"Source: {response_path or 'live agent logs'}")

    st.markdown('<div class="soc-section">Run the Healer on the Endpoint</div>', unsafe_allow_html=True)
    st.code("cd ~/vnc-project\npython3 detector/healer.py", language="bash")
    st.caption(
        "The healer prints the latest HIGH finding, asks for confirmation, and only then sends "
        "SIGKILL. FIM findings (Check D) have no process to kill and abort safely. The agent "
        "intentionally exposes no remediation command."
    )

elif page == "AI Settings":
    st.markdown(
        '<div class="soc-header"><h1>AI <span class="accent">Settings</span></h1>'
        '<div class="subtitle">Inference backend configuration</div></div>'
        '<div class="soc-rule"></div>',
        unsafe_allow_html=True,
    )
    st.session_state["live_model"] = st.toggle(
        "Run live model (GPU) instead of simulated output",
        value=st.session_state.get("live_model", False),
        help="When on, 'Run AI Analysis' calls run_inference.py via subprocess using the fine-tuned LoRA adapter. Falls back to a simulated verdict on failure.",
    )
    st.caption(
        "Model: meta-llama/Llama-3.2-1B-Instruct + LoRA adapter in ./results.\n"
        "Live inference needs the local model cache and (ideally) CUDA; it is slower to start."
    )

    st.markdown('<div class="soc-section">Lab Artifacts</div>', unsafe_allow_html=True)
    st.text_input(
        "Lab data folder",
        key="lab_dir",
        help=(
            "Folder that holds the Ubuntu VM's evidence: findings.jsonl, honeypot.log, "
            "response.log, test-log.md, and detector/*.json. Copy them from the VM or use "
            "its VirtualBox shared folder."
        ),
    )
    current_dir = st.session_state.get("lab_dir") or BASE_DIR
    statuses = lab_data.artifact_status(current_dir)
    found = sum(1 for path in statuses.values() if path)
    st.caption(f"{found}/{len(statuses)} artifacts found in {current_dir}")

    rows = [
        {
            "Artifact": name.replace("_", " "),
            "Status": "found" if path else "missing",
            "Path": path or "-",
        }
        for name, path in statuses.items()
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    # -- Telegram alerting (replaces the Discord webhook) ----------------
    st.markdown('<div class="soc-section">Telegram Alerts</div>', unsafe_allow_html=True)
    tg_cfg = telegram_config()
    tg_state = telegram_alerts.status(tg_cfg)

    if tg_state["configured"]:
        st.markdown(
            '<div class="status-pill"><span class="status-dot on"></span>Telegram configured</div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            f'<div class="ws-meta">{safe(tg_state["source"])}<br>'
            f'bot {safe(tg_state["bot"])} · chat {safe(tg_state["chat"])}</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="status-pill"><span class="status-dot off"></span>Telegram not configured</div>',
            unsafe_allow_html=True,
        )
        st.caption(
            "Set VEIL_TELEGRAM_BOT_TOKEN and VEIL_TELEGRAM_CHAT_ID, or add a [telegram] "
            "section to .streamlit/secrets.toml."
        )
        st.code(
            '[telegram]\nbot_token = "<token from @BotFather>"\nchat_id = "<your chat id>"',
            language="toml",
        )

    st.toggle(
        "Send Telegram alerts for HIGH findings on remote scan",
        key="tg_enabled",
        disabled=not tg_state["configured"],
        help=(
            "When on, each remote scan alerts every new HIGH finding once. Repeat scans "
            "of unchanged evidence stay silent."
        ),
    )

    t1, t2 = st.columns(2)
    with t1:
        if st.button(
            "Send Test Alert",
            key="tg_test",
            use_container_width=True,
            disabled=not tg_state["configured"],
        ):
            ok, err = telegram_alerts.send_test(tg_cfg)
            if ok:
                st.success("Test alert sent to Telegram.")
            else:
                st.error(f"Telegram error: {err}")
    with t2:
        if st.button(
            "Alert Current HIGH Findings",
            key="tg_alert_current",
            use_container_width=True,
            disabled=not tg_state["configured"],
        ):
            result = telegram_alerts.alert_new_high(findings, tg_cfg)
            if result["sent"]:
                st.success(f"Sent {result['sent']} alert(s).")
            elif result["already"]:
                st.info(f"All {result['already']} HIGH finding(s) were already alerted.")
            elif result["errors"]:
                st.error(f"Telegram error: {result['errors'][0]}")
            else:
                st.caption("No HIGH findings in the current feed.")

    tg_history = telegram_alerts.load_state()
    if tg_history["log"]:
        with st.expander("Recent Telegram alerts"):
            history = pd.DataFrame(tg_history["log"])[
                ["at", "check", "process", "port", "ok", "error"]
            ]
            st.dataframe(history, width="stretch", hide_index=True)

    st.caption(
        "The dashboard alerts through Telegram only; Discord settings on the VM do not apply here."
    )
