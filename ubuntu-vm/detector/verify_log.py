#!/usr/bin/env python3
"""verify_log.py — verify the tamper-evident SHA-256 hash chain in findings.jsonl.

Each line in findings.jsonl carries a "previous_hash" field holding the SHA-256 of
the previous line's raw text (the first line uses the literal "GENESIS"). This
script replays that chain: it walks the file line by line, checks each line's
previous_hash against the running expected hash, and recomputes the running hash
from the current line's raw text. Any modification breaks the chain and is reported.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FINDINGS_PATH = os.path.join(HERE, "findings.jsonl")


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main():
    if not os.path.exists(FINDINGS_PATH):
        print(f"[ERROR] Log file not found: {FINDINGS_PATH}")
        return 1
    try:
        with open(FINDINGS_PATH, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        print(f"[ERROR] Cannot read {FINDINGS_PATH}: {e}")
        return 1

    if not lines:
        print("[SUCCESS] Log integrity verified. 0 records checked.")
        return 0

    expected = "GENESIS"
    for i, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            print(f"[ERROR] Tampering detected at line {i}!")
            return 1
        if record.get("previous_hash") != expected:
            print(f"[ERROR] Tampering detected at line {i}!")
            return 1
        expected = sha256(line)

    print(f"[SUCCESS] Log integrity verified. {len(lines)} records checked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
