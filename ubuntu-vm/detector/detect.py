#!/usr/bin/env python3
"""detect.py — endpoint-local detector for disguised processes owning listening sockets.

Enumerates LISTEN TCP sockets from /proc/net/tcp{,6}, resolves each to its owning
PID via /proc/<pid>/fd/*, and flags:

  Check A (HIGH)   comm matches a kernel-thread pattern AND owns a listening socket.
                   A real kernel thread has no network stack, no executable file,
                   and PPID 2 (kthreadd) — a planted process violates all three.
  Check B (MEDIUM) port not in allowlist.json AND comm is a VNC server name.

Output is JSON Lines: one object per finding, appended to findings.jsonl and
printed to stdout. Standard library only; runs unprivileged. If there are no
findings, nothing is written to stdout (exit 0).
"""
import datetime
import glob
import hashlib
import json
import os
import sys
import urllib.request

from utils import get_geoip

HERE = os.path.dirname(os.path.abspath(__file__))
ALLOWLIST_PATH = os.path.join(HERE, "allowlist.json")
FINDINGS_PATH = os.path.join(HERE, "findings.jsonl")
WEBHOOK_CONFIG_PATH = os.path.join(HERE, "webhook_config.json")

LISTEN_STATE = "0A"

KERNEL_THREAD_PATTERNS = (
    "kworker", "ksoftirqd", "migration", "rcu_",
    "kthreadd", "kblockd", "kauditd", "kswapd",
)

VNC_SERVER_NAMES = ("Xtigervnc", "Xvnc", "x11vnc", "vncserver")

FIM_BASELINE_PATH = os.path.join(HERE, "fim_baseline.json")
MONITORED_FILES = [
    os.path.expanduser("~/.ssh/authorized_keys"),
    "/etc/crontab",
]


def load_allowlist():
    try:
        with open(ALLOWLIST_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def load_telegram_config():
    """Return (bot_token, chat_id) from the config, or ("", "") if missing/unset."""
    try:
        with open(WEBHOOK_CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError):
        return "", ""
    token = (cfg.get("bot_token") or "").strip()
    chat_id = str(cfg.get("chat_id") or "").strip()
    return token, chat_id


def _escape_html(text):
    """Escape text for Telegram's HTML parse mode."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send_webhook(finding):
    """Send a Telegram alert for a HIGH-severity finding.

    Reads bot_token + chat_id from detector/webhook_config.json and calls the
    Telegram Bot API sendMessage endpoint. Missing/empty config = silent skip;
    a delivery failure (no internet, bad token, non-2xx) prints a warning to
    stderr and returns without raising — the detector must never crash because
    of alerting.
    """
    token, chat_id = load_telegram_config()
    if not token or not chat_id:
        return
    if os.environ.get("VEIL_SKIP_WEBHOOK") == "1":
        # Agent-driven scans: the SOC dashboard sends its own de-duplicated
        # alerts, and blocking here delays the scan reply. See veil_agent.py.
        return

    evidence = str(finding.get("evidence", "N/A"))[:900]
    text = (
        "🚨 <b>HIGH SEVERITY ALERT</b>\n\n"
        f"<b>Process Name:</b> {_escape_html(finding.get('process_name', 'N/A'))}\n"
        f"<b>PID:</b> {_escape_html(finding.get('pid', 'N/A'))}\n"
        f"<b>Port:</b> {_escape_html(finding.get('port', 'N/A'))}\n"
        f"<b>Evidence:</b> {_escape_html(evidence)}\n"
        f"<b>MITRE Tag:</b> {_escape_html(finding.get('check', 'N/A'))}"
    )
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
    except Exception as exc:
        print(f"[WARN] webhook delivery failed: {exc}", file=sys.stderr)


def enumerate_listeners():
    """Yield (port, inode) for every LISTEN socket in /proc/net/tcp and tcp6.

    Field layout (whitespace-split): 0=sl 1=local_addr 2=remote_addr 3=state
    4..8=queues/timers/retransmit 9=uid ... and inode sits at index 9 for the
    tcp (IPv4) table. We read only port (from local_addr) and inode.
    """
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r", encoding="ascii") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[0] == "sl":
                continue
            if parts[3] != LISTEN_STATE:
                continue
            try:
                port = int(parts[1].rsplit(":", 1)[1], 16)
                inode = int(parts[9])
            except (ValueError, IndexError):
                continue
            yield port, inode


def build_inode_to_pid(needed_inodes):
    """Map the given socket inodes -> pid by scanning /proc/<pid>/fd/* symlinks.

    Only records inodes we actually care about (the LISTEN sockets) and stops
    scanning once all are resolved — avoids walking every fd of every process.
    """
    needed = set(needed_inodes)
    mapping = {}
    for pid_dir in glob.glob("/proc/[0-9]*"):
        if not needed:
            break
        pid = int(os.path.basename(pid_dir))
        fd_dir = os.path.join(pid_dir, "fd")
        try:
            entries = os.listdir(fd_dir)
        except OSError:
            continue  # permission denied or pid already gone
        for fd in entries:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("socket:["):
                inode = int(target[len("socket:["):-1])
                if inode in needed:
                    mapping[inode] = pid
                    needed.discard(inode)
    return mapping


def get_process_info(pid):
    """Return (comm, ppid, exe); an unreadable field becomes None.

    Note: there is no /proc/<pid>/ppid file on Linux — the parent PID lives in
    /proc/<pid>/stat (field 4) and /proc/<pid>/status ("PPid:"). We read status.
    """
    base = "/proc/%d" % pid
    try:
        with open(base + "/comm", "r", encoding="ascii") as f:
            comm = f.read().strip()
    except OSError:
        comm = None
    ppid = None
    try:
        with open(base + "/status", "r", encoding="ascii") as f:
            for line in f:
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                    break
    except (OSError, ValueError, IndexError):
        ppid = None
    try:
        exe = os.readlink(base + "/exe")
    except OSError:
        exe = None
    return comm, ppid, exe


_last_line = None  # cache of the most recently written line (avoids re-reading the file per finding)


def _read_last_line():
    """Return the last line of findings.jsonl (no trailing newline), or None."""
    try:
        with open(FINDINGS_PATH, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    return lines[-1] if lines else None


def emit(finding):
    global _last_line
    if _last_line is None:
        _last_line = _read_last_line()  # read the file once, on the first finding
    prev = "GENESIS" if _last_line is None else hashlib.sha256(_last_line.encode("utf-8")).hexdigest()
    finding["previous_hash"] = prev
    ip = finding.get("remote_ip") or finding.get("ip")
    if ip:
        finding["geoip"] = get_geoip(ip)
    line = json.dumps(finding, sort_keys=True)
    with open(FINDINGS_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    _last_line = line
    print(line)
    if finding.get("severity") == "HIGH":
        send_webhook(finding)


def _file_state(path):
    """SHA-256 of a file's raw bytes, or None if the file is missing/unreadable."""
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def _load_fim_baseline():
    try:
        with open(FIM_BASELINE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _save_fim_baseline(baseline):
    with open(FIM_BASELINE_PATH, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2, sort_keys=True)


def check_fim():
    """Compare monitored files to their baseline; save the baseline on first run.

    Check D (HIGH): a monitored file's current SHA-256 differs from the stored
    baseline — a possible backdoor persistence change.
    """
    current = {path: _file_state(path) for path in MONITORED_FILES}
    baseline = _load_fim_baseline()
    if baseline is None:
        _save_fim_baseline(current)  # first run: establish the baseline, no findings
        return
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    for path in MONITORED_FILES:
        if current.get(path) != baseline.get(path):
            emit({
                "timestamp": timestamp,
                "check": "D",
                "severity": "HIGH",
                "file": path,
                "evidence": f"File integrity violation: {path} has been modified.",
            })


def main():
    allowlist = load_allowlist()
    allowed_ports = set(allowlist.get("ports", []))

    listeners = list(enumerate_listeners())
    inode_to_pid = build_inode_to_pid({inode for _, inode in listeners})

    seen = set()  # (pid, port): dedupe the IPv4 + IPv6 sockets of one listener
    for port, inode in listeners:
        pid = inode_to_pid.get(inode)
        if pid is None:
            continue
        key = (pid, port)
        if key in seen:
            continue
        seen.add(key)

        comm, ppid, exe = get_process_info(pid)
        if comm is None:
            continue

        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # Check A (HIGH): kernel-thread name owning a listening socket.
        if any(comm.startswith(p) for p in KERNEL_THREAD_PATTERNS):
            emit({
                "timestamp": timestamp,
                "check": "A",
                "severity": "HIGH",
                "pid": pid,
                "process_name": comm,
                "port": port,
                "binary_path": exe,
                "parent_pid": ppid,
                "evidence": (
                    "process '%s' matches a kernel-thread pattern but owns a "
                    "listening socket on port %d; real exe %s; PPID %s (kernel "
                    "threads have no exe and PPID 2/kthreadd)"
                    % (comm, port,
                       exe if exe else "unreadable",
                       str(ppid) if ppid is not None else "unreadable")
                ),
            })
            continue

        # Check B (MEDIUM): VNC server on a non-allowlisted port.
        if port not in allowed_ports and comm in VNC_SERVER_NAMES:
            emit({
                "timestamp": timestamp,
                "check": "B",
                "severity": "MEDIUM",
                "pid": pid,
                "process_name": comm,
                "port": port,
                "binary_path": exe,
                "parent_pid": ppid,
                "evidence": (
                    "VNC server process '%s' is listening on port %d, which is "
                    "not in the allowlist" % (comm, port)
                ),
            })

    check_fim()


def print_banner():
    """Print the VEIL ASCII banner and the analysis-starting subtitle."""
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    RESET = "\033[0m"
    logo = "\n".join([
        "██╗   ██╗███████╗██╗██╗",
        "██║   ██║██╔════╝██║██║",
        "██║   ██║█████╗  ██║██║",
        "╚██╗ ██╔╝██╔══╝  ██║██║",
        " ╚████╔╝ ███████╗██║███████╗",
        "  ╚═══╝  ╚══════╝╚═╝╚══════╝",
        "VNC Endpoint Invariant Logic",
    ])
    print(f"{CYAN}{logo}{RESET}")
    print(f"{GREEN}[*] Starting Endpoint Analysis...{RESET}")


if __name__ == "__main__":
    print_banner()
    main()
