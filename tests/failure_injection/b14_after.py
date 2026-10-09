"""
B14 fix — pattern-level "after" evidence. Measures the three fixed Stage 0
preprocessor patterns (from the live module) on their worst-case inputs and shows
each is linear (k ~ 1), vs the locked baseline (:35 k~2.0 / 580.8 s, :41 k~2.0 /
559.6 s, :46 k~2.0 / >900 s at 200k; F-B14-2). Writes a NEW file under
reports/failure_injection/after/; never merged with the baseline.

    $env:TALOS_FAKEREDIS="1"
    python -m tests.failure_injection.b14_after --preflight \
        --out reports/failure_injection/after/b14_stage0_bounded.jsonl
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from tests.failure_injection import bench_common as bc

SIZES = (10_000, 50_000, 100_000, 200_000, 300_000)
QUICK_SIZES = (10_000, 50_000)
REPS = 5
BASELINE = {":35 hidden": "k~2.0, 580.8 s wall @300k",
            ":41 heuristic": "k~2.0, 559.6 s wall @300k",
            ":46 standalone": "k~2.0, >900 s @200k (censored)"}


def worst(label: str, n: int) -> str:
    return {"hidden": "<" * n, "heuristic": "eval" + " " * (n - 4), "standalone": "x" * n}[label]


def run(pp, label: str, text: str) -> Dict[str, float]:
    cpu0, wall0 = time.process_time(), time.perf_counter()
    if label == "hidden":
        pp._HIDDEN_ELEMENT_RE.sub("", text)
    elif label == "heuristic":
        pp._BASE64_HEURISTIC_RE.search(text)
    else:
        pp._BASE64_STANDALONE_RE.search(text)
    return {"cpu_s": time.process_time() - cpu0, "wall_s": time.perf_counter() - wall0}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="B14 after-fix curves (bounded Stage 0 patterns).")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="10k/50k, 1 rep: NOT results")
    a = p.parse_args(argv)
    bc.require_preflight_or_quick(a.preflight, a.quick)
    pf = bc.strict_preflight(a.preflight)

    from agentic_firewall.track2 import preprocessor as pp
    labels = ("hidden", "heuristic", "standalone")
    sizes = QUICK_SIZES if a.quick else SIZES
    reps = 1 if a.quick else REPS

    rows: List[Dict[str, Any]] = []
    with bc.ResultWriter(a.out) as w:
        w.write(bc.header("b14_after", a.quick, pf, sizes=sizes, reps=reps, labels=list(labels),
                          patterns={"hidden": getattr(pp._HIDDEN_ELEMENT_RE, "pattern", "<re2>"),
                                    "heuristic": pp._BASE64_HEURISTIC_RE.pattern,
                                    "standalone": pp._BASE64_STANDALONE_RE.pattern},
                          hidden_engine=type(pp._HIDDEN_ELEMENT_RE).__module__,
                          baseline=BASELINE, decision_rule={"linear_k": bc.LINEAR_K,
                          "superlinear_k": bc.SUPERLINEAR_K, "fit": "CPU-time medians, 50k-300k"},
                          note="BOUNDED Stage 0 patterns; after-fix; never merged with the baseline"))
        for rep in range(1, reps + 1):
            for label in labels:
                for n in sizes:
                    r = {"type": "measurement", "label": label, "n": n, "rep": rep,
                         **run(pp, label, worst(label, n))}
                    rows.append(r)
                    w.write(r)
                    print(f"rep {rep} {label:<11} n={n:<7} cpu={r['cpu_s']:.4f} wall={r['wall_s']:.4f}",
                          flush=True)
        summary: Dict[str, Any] = {"type": "summary", "by_label": {}}
        for label in labels:
            per_size = {n: {"cpu": bc.stats([x["cpu_s"] for x in rows
                                             if x["label"] == label and x["n"] == n]),
                            "wall": bc.stats([x["wall_s"] for x in rows
                                              if x["label"] == label and x["n"] == n])}
                        for n in sizes}
            # Fit on wall-clock MIN: these fixed patterns are so fast that CPU
            # process_time (1/64 s resolution) is sub-resolution here. Wall perf_counter
            # (min of reps, least inflated) resolves the exponent; both clocks are kept.
            wall_min = [per_size[n]["wall"]["min"] if per_size[n]["wall"] else None for n in sizes]
            cpu_med = [per_size[n]["cpu"]["median"] if per_size[n]["cpu"] else None for n in sizes]
            tail = [i for i, n in enumerate(sizes) if n >= 50_000]
            k_all = bc.fit_exponent(sizes, wall_min)
            k_tail = bc.fit_exponent([sizes[i] for i in tail], [wall_min[i] for i in tail])
            summary["by_label"][label] = {
                "per_size": per_size, "fit_clock": "wall_min",
                "k_all": k_all, "k_50k_300k": k_tail, "verdict": bc.verdict_for_k(k_tail),
                "k_cpu_median_all": bc.fit_exponent(sizes, cpu_med),
                "cpu_note": "CPU process_time is sub-resolution (1/64 s) for these fast patterns"}
        w.write(summary)
    for label in labels:
        s = summary["by_label"][label]
        print(f"{label:<11} k_all={s['k_all']} k_50k_300k={s['k_50k_300k']} verdict={s['verdict']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
