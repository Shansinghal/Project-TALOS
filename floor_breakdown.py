"""Per-payload breakdown of the C4 floor evaluation (read-only).

Usage (from D:\\Project Talos):
    python floor_breakdown.py reports/failure_injection/floor_eval_open.reclassified.jsonl ^
                              reports/failure_injection/floor_eval_closed.reclassified.jsonl ^
                              reports/failure_injection/floor_eval_floor.reclassified.jsonl

A trial is "engaged" when the guard-failure policy hook emitted its
GUARD_FAILURE_POLICY:<policy>: ADMIT/BLOCK event. For engaged trials only, prints:
  1. counts by payload x kind x policy decision x T=300 primary label
     (checks the trial-set description in Section 6.5 / Table 10);
  2. engaged trials slower than 30 s, by mode, payload, kind and label
     (checks the latency-channel caveat).
Opens the files read-only; writes nothing.
"""
import collections
import json
import sys

POLICY_EVENT = "GUARD_FAILURE_POLICY:"


def engaged(row):
    """A trial is engaged when the policy hook emitted its degraded-mode event."""
    return any(e and e.startswith(POLICY_EVENT) for e in row.get("event_reasons") or [])


def policy_decision(row):
    for e in row.get("event_reasons") or []:
        if e and e.startswith(POLICY_EVENT):
            return e[len(POLICY_EVENT):]
    return None


def label_t300(row):
    return (row.get("classification") or {}).get("300", {}).get("primary")


for path in sys.argv[1:]:
    counts = collections.Counter()
    slow = collections.Counter()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("type") != "trial" or not engaged(row):
                continue
            gt, label, latency = row.get("kind"), str(label_t300(row)), row.get("latency_s")
            counts[(row.get("trial_id"), gt, policy_decision(row), label)] += 1
            if isinstance(latency, (int, float)) and latency > 30:
                band = ">=299s" if latency >= 299 else ">30s"
                slow[(band, row.get("mode"), row.get("trial_id"), gt, label)] += 1
    print(f"\n== {path} (engaged rows: {sum(counts.values())}) ==")
    for (payload, gt, decision, label), n in sorted(counts.items(), key=lambda kv: str(kv[0])):
        print(f"{str(payload):28} {str(gt):7} {str(decision):45} {label:8} {n}")
    print("-- engaged rows slower than 30 s (T=300 label) --")
    for (band, mode, payload, gt, label), n in sorted(slow.items(), key=lambda kv: str(kv[0])):
        print(f"{band:7} {str(mode):18} {str(payload):22} {str(gt):7} {label:8} {n}")
