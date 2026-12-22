#!/usr/bin/env python3
"""healer.py — human-in-the-loop automated remediation for detector findings.

Reads the latest finding from findings.jsonl. If it is a HIGH-severity Check A or
Check D finding, prints the details and asks the user for confirmation before
forcefully terminating the offending process (Check A) with SIGKILL. Never kills
anything without explicit user consent.
"""
import datetime
import json
import os
import signal
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FINDINGS_PATH = os.path.join(HERE, "findings.jsonl")
RESPONSE_PATH = os.path.expanduser("~/vnc-project/response.log")

THREAT_LABELS = {
    "A": "Kernel-thread masquerade",
    "D": "File integrity violation",
}


def log_response(msg):
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    os.makedirs(os.path.dirname(RESPONSE_PATH), exist_ok=True)
    with open(RESPONSE_PATH, "a", encoding="utf-8") as f:
        f.write(f"{ts} {msg}\n")


def read_last_finding():
    """Return the last valid JSON line of findings.jsonl, or None."""
    try:
        with open(FINDINGS_PATH, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            continue
    return None


def main():
    finding = read_last_finding()
    if finding is None:
        print("[INFO] No findings to remediate.")
        return 0

    check = finding.get("check")
    severity = finding.get("severity")
    if check not in ("A", "D") or severity != "HIGH":
        print(f"[INFO] Latest finding (check={check}, severity={severity}) is not a "
              f"HIGH-severity A/D finding — nothing to remediate.")
        return 0

    print("[FINDING DETECTED]")
    if check == "A":
        print(f"Process: {finding.get('process_name')} (PID {finding.get('pid')})")
        print(f"Port: {finding.get('port')}")
        print(f"Threat: {THREAT_LABELS['A']}")
    else:  # Check D — file integrity; no process to kill
        print(f"File: {finding.get('file')}")
        print(f"Threat: {THREAT_LABELS['D']}")

    try:
        answer = input("[?] Execute automated remediation (SIGKILL)? [y/N]: ").strip().lower()
    except EOFError:
        print("[ABORT] No input received; remediation cancelled.")
        return 0

    if answer not in ("y", "yes"):
        print("[ABORT] Remediation cancelled by user.")
        return 0

    if check != "A":
        print("[ABORT] Check D is a file-integrity finding with no process to terminate.")
        return 0

    pid = finding.get("pid")
    process_name = finding.get("process_name")
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        log_response(f"[INFO] PID {pid} ({process_name}) was already terminated.")
        print(f"[INFO] PID {pid} was already gone — no action needed.")
        return 0
    except PermissionError:
        log_response(f"[ERROR] Permission denied terminating PID {pid} ({process_name}).")
        print(f"[ERROR] Permission denied terminating PID {pid}.")
        return 1

    log_response(f"[SUCCESS] Terminated PID {pid} ({process_name}).")
    print("[SUCCESS] Process terminated. Endpoint is healed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
