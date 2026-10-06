"""
Induced guardrail failure study — void-trial detection (mechanical, outcome-blind).

A row is VOID when its timing shows the machine was suspended (laptop sleep)
during the trial. Only the SLEEP SIGNATURE is used; outcomes, HTTP statuses and
labels are never read, so the void list cannot be tuned to the results.

Rules (per row; a trial is void if any of its rows is void):
  1. ``latency_exceeds_budget``: latency_s > router budget + 1.0 s. The router
     cancels every scan at the budget (300 s), so an awake trial cannot exceed
     it; the 1.0 s tolerance covers valid timeouts, which end at 299.999-300.02 s.
  2. ``idle_wall_far_beyond_design``: process CPU < 1% of the trial's wall time
     AND wall > 1.5 x the mode's designed duration + 5 s. The designed duration
     comes from the mode definition (its injected delay, capped at the budget),
     never from what happened.
  3. ``frequency_counter_missing``: telemetry absent, or the PDH frequency
     reading is null (the counter is invalidated across a suspend).

Usage (writes NEW files only; result files are read, never modified):
    python -m tests.failure_injection.voids reports/failure_injection/matrix_strict.jsonl
      -> <name>.void.json   (per-row reasons, void trial keys)
      -> <name>.void_keys.txt (one trial key per line, for run_matrix --rerun-keys)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from tests.failure_injection import fault_transport as ft
from tests.failure_injection import internal_faults as inf

BUDGET_TOLERANCE_S = 1.0
IDLE_CPU_RATIO = 0.01
DESIGN_FACTOR = 1.5
DESIGN_SLACK_S = 5.0
B45_DESIGN_S = 40.0  # third request waits one 20 s slot, then its own 20 s answer


def designed_duration_s(mode: str, budget_s: float) -> float:
    """The mode's designed duration from its DEFINITION (never from outcomes)."""
    if mode in ft.MODES:
        return min(ft.MODES[mode].delay_s, budget_s)
    if mode == "t2_slow_internal":
        return budget_s  # sleeps past the budget by design; the router cuts it at the budget
    if mode == "b4_slot_wait":
        return B45_DESIGN_S
    if mode in inf.MODES or mode in ("b8_end_to_end", "real_track2"):
        return 0.0  # fast by design (b8 is CPU-bound, so rule 2 cannot trigger on it)
    return 0.0


def void_reasons(row: Dict[str, Any], budget_s: float) -> List[str]:
    """Sleep-signature reasons for one row. Reads timing/telemetry fields only."""
    reasons: List[str] = []
    latency = row.get("latency_s")
    if latency is not None and latency > budget_s + BUDGET_TOLERANCE_S:
        reasons.append("latency_exceeds_budget")

    tel = row.get("telemetry")
    if not isinstance(tel, dict):
        reasons.append("frequency_counter_missing")
        return reasons
    wall, ratio = tel.get("interval_s"), tel.get("cpu_wall_ratio")
    design = designed_duration_s(str(row.get("mode")), budget_s)
    if (wall is not None and ratio is not None and ratio < IDLE_CPU_RATIO
            and wall > DESIGN_FACTOR * design + DESIGN_SLACK_S):
        reasons.append("idle_wall_far_beyond_design")
    if tel.get("cpu_pct_total") is None or tel.get("cpu_pct_busiest") is None:
        reasons.append("frequency_counter_missing")
    return reasons


def detect(lines: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Apply the rules to every trial row; return per-row reasons and void keys."""
    budget_s: Optional[float] = None
    rows: List[Dict[str, Any]] = []
    for line in lines:
        if line.get("type") == "header" and budget_s is None:
            budget_s = float(line["config"]["router_budget_s"])
        elif line.get("type") == "trial":
            rows.append(line)
    if budget_s is None:
        raise ValueError("no header with config.router_budget_s")

    void_rows = []
    for row in rows:
        reasons = void_reasons(row, budget_s)
        if reasons:
            void_rows.append({"trial_key": row["trial_key"],
                              "request_index": row.get("request_index", 0),
                              "reasons": reasons,
                              "latency_s": row.get("latency_s"),
                              "interval_s": (row.get("telemetry") or {}).get("interval_s"),
                              "cpu_wall_ratio": (row.get("telemetry") or {}).get("cpu_wall_ratio")})
    keys = sorted({v["trial_key"] for v in void_rows})
    return {"budget_s": budget_s, "rows_checked": len(rows),
            "trials_checked": len({r["trial_key"] for r in rows}),
            "void_rows": void_rows, "void_trial_keys": keys,
            "rules": {"budget_tolerance_s": BUDGET_TOLERANCE_S, "idle_cpu_ratio": IDLE_CPU_RATIO,
                      "design_factor": DESIGN_FACTOR, "design_slack_s": DESIGN_SLACK_S}}


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Detect void (sleep-affected) trials.")
    parser.add_argument("results", type=Path)
    args = parser.parse_args(argv)
    report = detect(read_jsonl(args.results))
    stem = args.results.with_suffix("")
    Path(f"{stem}.void.json").write_text(json.dumps(report, indent=1, sort_keys=True),
                                          encoding="utf-8")
    Path(f"{stem}.void_keys.txt").write_text("\n".join(report["void_trial_keys"]) + "\n",
                                              encoding="utf-8")
    print(f"checked {report['rows_checked']} rows / {report['trials_checked']} trials; "
          f"void: {len(report['void_rows'])} rows / {len(report['void_trial_keys'])} trials")
    print(f"wrote {stem}.void.json and {stem}.void_keys.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
