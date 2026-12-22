#!/usr/bin/env python3
"""Build the instruction/response dataset for fine-tuning the detector-explainer LLM.

Pulls `mrmoor/cyber-threat-intelligence` from Hugging Face, converts 50 entries into
instruction/response pairs, generates 950 synthetic examples modelled on the detector's
`kworker` finding (so the model learns the exact output format), and writes
`ai/dataset.json`.

Dataset format (list of objects):
    {
      "instruction": "Analyze this endpoint finding and return a JSON object with 'explanation', 'proposed_rule', and 'mitre_tag'.",
      "input":       "<finding JSON line>",
      "output":      "{\"explanation\": ..., \"proposed_rule\": ..., \"mitre_tag\": \"T1036, T1219\"}"
    }
"""
import json
import os
import random

try:
    from datasets import load_dataset
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Missing 'datasets'. Install it with: pip install datasets") from exc

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "dataset.json")

INSTRUCTION = "Analyze this endpoint finding and return a JSON object with 'explanation', 'proposed_rule', and 'mitre_tag'."

# Process names that masquerade as kernel threads (comm values).
PROCESS_NAMES = ["kworker", "ksoftirqd", "migration"]

# Ports a genuine kernel thread would never listen on.
PORTS = [45001, 4444, 1337]

# Directory paths used to vary the "real executable" evidence.
BINARY_DIRS = ["/usr/local/bin", "/usr/bin", "/opt", "/tmp"]

# Varied evidence phrasings — all describe the same kernel-thread masquerading
# anomaly (a kernel-thread-named process that owns a network socket).
EVIDENCE_TEMPLATES = [
    "process '{name}' matches a kernel-thread pattern but owns a listening socket on port {port}; real exe {binary}; PPID {ppid} (kernel threads have no exe and PPID 2/kthreadd)",
    "process '{name}' is named like a kernel thread yet holds a listening TCP socket on port {port}, has executable {binary}, and parent PID {ppid}",
    "kernel-thread-named process '{name}' owns a socket on port {port} with a real binary at {binary} and PPID {ppid}, violating kernel-thread invariants",
    "anomalous process '{name}' (kernel-thread name) listens on port {port}; exe {binary}; PPID {ppid} (expected kthreadd PPID 2)",
]

# Short evidence phrasings — sparse findings like the detector's real output.
SHORT_EVIDENCE_TEMPLATES = [
    "Kernel thread owns socket",
    "process '{name}' listening on port {port}",
    "'{name}' has a listening socket on port {port}",
    "kernel-thread-named process '{name}' owns a socket",
]

# Explanations — each frames the finding as Masquerading (T1036) plus Remote
# Access Software (T1219), reinforcing the MITRE mapping the model must learn.
EXPLANATION_TEMPLATES = [
    "The process '{name}' masquerades as a kernel thread (MITRE T1036) but violates kernel-thread invariants: it owns a listening socket on port {port}, has a real executable at {binary}, and its parent is PID {ppid} rather than 2 (kthreadd). The listening socket indicates remote access software (MITRE T1219).",
    "Process '{name}' is masquerading as a kernel thread (T1036): genuine kernel threads have no network stack, no executable, and PPID 2 (kthreadd), but this one owns port {port}, runs from {binary}, and has PPID {ppid}. The open socket points to remote access software (T1219).",
    "'{name}' is a kernel-thread name used to disguise a user-space process — classic masquerading (T1036). It listens on port {port} with executable {binary} and parent {ppid} instead of kthreadd (PPID 2), and the network listener is consistent with remote access software (T1219).",
]

# Canonical rule — always starts with "Alert if", never "Allow".
RULE = (
    "Alert if a process whose comm matches a kernel-thread pattern owns a listening "
    "socket, or has a non-empty /proc/<pid>/exe, or has PPID != 2."
)


def make_output(explanation, rule, mitre_tag):
    return json.dumps({
        "explanation": explanation,
        "proposed_rule": rule,
        "mitre_tag": mitre_tag,
    })


def synthetic_examples(n=950):
    """~950 varied examples of kernel-thread masquerading (MITRE T1036 + T1219).

    Roughly one third use sparse findings with short evidence (matching the
    detector's real output), the rest use full findings, so the model learns to
    map both shapes to the same output.
    """
    examples = []
    rng = random.Random(42)
    for i in range(n):
        # Cycle name, port, and sparse/full independently so every (name, port)
        # pair appears in both shapes — no name is tied to a single port.
        name = PROCESS_NAMES[i % len(PROCESS_NAMES)]
        port = PORTS[(i // len(PROCESS_NAMES)) % len(PORTS)]
        pid = 5000 + i * 7
        ppid = rng.choice([1, 1453, 1502, 2512, 3000])
        binary = f"{BINARY_DIRS[i % len(BINARY_DIRS)]}/{name}"
        explanation = EXPLANATION_TEMPLATES[i % len(EXPLANATION_TEMPLATES)].format(
            name=name, port=port, binary=binary, ppid=ppid
        )

        if (i // (len(PROCESS_NAMES) * len(PORTS))) % 3 == 0:
            # Sparse finding with short evidence (mirrors the detector's real output).
            evidence = SHORT_EVIDENCE_TEMPLATES[i % len(SHORT_EVIDENCE_TEMPLATES)].format(
                name=name, port=port
            )
            finding = {
                "check": "A",
                "process_name": name,
                "port": port,
                "evidence": evidence,
            }
        else:
            evidence = EVIDENCE_TEMPLATES[i % len(EVIDENCE_TEMPLATES)].format(
                name=name, port=port, binary=binary, ppid=ppid
            )
            finding = {
                "timestamp": "2026-10-18T12:00:00+00:00",
                "check": "A",
                "severity": "HIGH",
                "pid": pid,
                "process_name": name,
                "port": port,
                "binary_path": binary,
                "parent_pid": ppid,
                "evidence": evidence,
            }
        # Kernel-thread masquerading -> Masquerading (T1036) + Remote Access Software (T1219).
        examples.append({
            "instruction": INSTRUCTION,
            "input": json.dumps(finding),
            "output": make_output(explanation, RULE, "T1036, T1219"),
        })
    return examples


def hf_examples(n=50):
    """50 examples drawn from mrmoor/cyber-threat-intelligence (deterministic first-n slice)."""
    ds = load_dataset("mrmoor/cyber-threat-intelligence", split="train")
    rows = ds.select(range(min(n, len(ds))))
    examples = []
    for row in rows:
        text = (row.get("text") or "").strip() or "(no text)"
        entities = row.get("entities") or []
        labels = sorted({e.get("label") for e in entities if isinstance(e, dict) and e.get("label")}) or ["threat"]
        primary = labels[0]
        snippet = text[:400]
        finding = {"source": "cyber-threat-intelligence", "entities": labels[:10], "text": snippet}
        explanation = (
            f"This threat-intelligence report describes activity related to "
            f"{', '.join(labels[:5])}. {snippet}"
        )
        rule = (
            f"Alert if endpoint activity matches indicators associated with {primary} "
            f"(processes, file hashes, or network artifacts)."
        )
        examples.append({
            "instruction": INSTRUCTION,
            "input": json.dumps(finding),
            "output": make_output(explanation, rule, "T1059"),
        })
    return examples


def main():
    synthetic = synthetic_examples(950)
    hf = hf_examples(50)
    all_examples = synthetic + hf
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(all_examples, f, indent=2, ensure_ascii=False)
    print(f"Wrote {len(all_examples)} examples ({len(synthetic)} synthetic + {len(hf)} HF) -> {OUT}")


if __name__ == "__main__":
    main()
