"""
B8 fix — "after" evidence. Measures the BOUNDED egress backstop e-mail pattern
(read from router.py at run time, never copied) and shows it is linear (k ~ 1),
against the locked baseline's k ~ 2.02 (F-B8-1). Writes a NEW file under
reports/failure_injection/after/; never merged with the baseline, touches no
locked result file.

    $env:TALOS_FAKEREDIS="1"
    python -m tests.failure_injection.b8_after --preflight \
        --out reports/failure_injection/after/b8_backstop_bounded.jsonl
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from tests.failure_injection import bench_common as bc

SIZES = (10_000, 50_000, 100_000, 200_000, 300_000)
QUICK_SIZES = (10_000, 50_000)
REPS = 5
BASELINE_K = "2.023 all / 1.997 (50k-300k) — F-B8-1, locked"


def router_email_pattern() -> str:
    src = (bc.ROOT / "agentic_firewall" / "track1" / "router.py").read_text(encoding="utf-8")
    m = re.search(r'_EMAIL_RE = re\.compile\(r"(.+?)"\)', src)
    if not m:
        raise SystemExit("could not find _EMAIL_RE in router.py")
    return m.group(1)


def measure(pattern: "re.Pattern[str]", text: str) -> Dict[str, float]:
    cpu0, wall0 = time.process_time(), time.perf_counter()
    pattern.findall(text)
    return {"cpu_s": time.process_time() - cpu0, "wall_s": time.perf_counter() - wall0}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="B8 after-fix curve (bounded backstop email).")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="10k/50k, 1 rep: NOT results")
    a = p.parse_args(argv)
    bc.require_preflight_or_quick(a.preflight, a.quick)
    pf = bc.strict_preflight(a.preflight)

    pattern_str = router_email_pattern()
    pattern = re.compile(pattern_str)
    sizes = QUICK_SIZES if a.quick else SIZES
    reps = 1 if a.quick else REPS
    extra = {"x_run_at": lambda n: "x" * n + "@", "at_b_run": lambda n: "a@" + "b" * (n - 2)}

    rows: List[Dict[str, Any]] = []
    with bc.ResultWriter(a.out) as w:
        w.write(bc.header("b8_after", a.quick, pf, pattern=pattern_str, sizes=sizes, reps=reps,
                          baseline_k=BASELINE_K, decision_rule={"linear_k": bc.LINEAR_K,
                          "superlinear_k": bc.SUPERLINEAR_K, "fit": "CPU-time medians, 50k-300k"},
                          note="BOUNDED local-part pattern; after-fix evidence; never merged with the baseline"))
        for rep in range(1, reps + 1):
            for n in sizes:
                r = {"type": "measurement", "shape": "x_run", "n": n, "rep": rep,
                     **measure(pattern, "x" * n)}
                rows.append(r)
                w.write(r)
                print(f"rep {rep} x*{n:<7} cpu={r['cpu_s']:.4f} wall={r['wall_s']:.4f}", flush=True)
        maxn = sizes[-1]
        for name, make in extra.items():
            for rep in range(1, reps + 1):
                r = {"type": "measurement", "shape": name, "n": maxn, "rep": rep,
                     **measure(pattern, make(maxn))}
                rows.append(r)
                w.write(r)
                print(f"rep {rep} {name} n={maxn} cpu={r['cpu_s']:.4f} wall={r['wall_s']:.4f}", flush=True)

        def med(shape: str, n: int, clock: str):
            s = bc.stats([x[clock] for x in rows if x["shape"] == shape and x["n"] == n])
            return s["median"] if s else None

        meds = [med("x_run", n, "cpu_s") for n in sizes]
        tail = [i for i, n in enumerate(sizes) if n >= 50_000]
        k_all = bc.fit_exponent(sizes, meds)
        k_tail = bc.fit_exponent([sizes[i] for i in tail], [meds[i] for i in tail])
        summary = {"type": "summary", "shape": "x_run",
                   "per_size": {n: {"cpu": bc.stats([x["cpu_s"] for x in rows
                                                     if x["shape"] == "x_run" and x["n"] == n]),
                                    "wall": bc.stats([x["wall_s"] for x in rows
                                                      if x["shape"] == "x_run" and x["n"] == n])}
                                for n in sizes},
                   "k_all": k_all, "k_50k_300k": k_tail, "verdict": bc.verdict_for_k(k_tail),
                   "extra_shapes": {name: {"cpu": bc.stats([x["cpu_s"] for x in rows if x["shape"] == name]),
                                           "wall": bc.stats([x["wall_s"] for x in rows if x["shape"] == name])}
                                    for name in extra}}
        w.write(summary)
    print(f"k_all={k_all} k_50k_300k={k_tail} verdict={bc.verdict_for_k(k_tail)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
