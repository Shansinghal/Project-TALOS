"""
B8-twin fix — pattern-level "after" evidence for the two email twins (read from
source): tiered_gate.py:42 and extraction.py:71. Shows each is linear (k ~ 1) vs
the B8-class quadratic baseline. Pattern-level only (these are size-gated / trusted,
no end-to-end headline). New file under reports/failure_injection/after/; never
merged with the baseline.

    $env:TALOS_FAKEREDIS="1"
    python -m tests.failure_injection.b8_twins_after --preflight \
        --out reports/failure_injection/after/b8_twins_bounded.jsonl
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

SOURCES = {
    "tiered_gate.py:42": ("agentic_firewall/track2/tiered_gate.py",
                          r'_EMAIL_RE = re\.compile\(r"(.+?)"\)'),
    "extraction.py:71": ("agentic_firewall/track3/extraction.py",
                         r"email_regex = re\.compile\(r'(.+?)'\)"),
}


def load(rel: str, locate: str) -> "re.Pattern[str]":
    m = re.search(locate, (bc.ROOT / rel).read_text(encoding="utf-8"))
    if not m:
        raise SystemExit(f"could not find pattern in {rel}")
    return re.compile(m.group(1))


def measure(pattern: "re.Pattern[str]", text: str) -> Dict[str, float]:
    cpu0, wall0 = time.process_time(), time.perf_counter()
    pattern.findall(text)
    return {"cpu_s": time.process_time() - cpu0, "wall_s": time.perf_counter() - wall0}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="B8-twins after-fix curves (bounded email patterns).")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="10k/50k, 1 rep: NOT results")
    a = p.parse_args(argv)
    bc.require_preflight_or_quick(a.preflight, a.quick)
    pf = bc.strict_preflight(a.preflight)

    patterns = {name: load(rel, loc) for name, (rel, loc) in SOURCES.items()}
    sizes = QUICK_SIZES if a.quick else SIZES
    reps = 1 if a.quick else REPS

    rows: List[Dict[str, Any]] = []
    with bc.ResultWriter(a.out) as w:
        w.write(bc.header("b8_twins_after", a.quick, pf, sizes=sizes, reps=reps,
                          patterns={name: pat.pattern for name, pat in patterns.items()},
                          baseline="B8-class quadratic (k~2.0) before the {1,64} fix",
                          decision_rule={"linear_k": bc.LINEAR_K, "superlinear_k": bc.SUPERLINEAR_K,
                                         "fit": "wall-clock min, 50k-300k"},
                          note="BOUNDED email patterns (local {1,64}); pattern-level after-fix; "
                               "never merged with the baseline"))
        for rep in range(1, reps + 1):
            for name, pat in patterns.items():
                for n in sizes:
                    r = {"type": "measurement", "pattern": name, "n": n, "rep": rep,
                         **measure(pat, "x" * n)}
                    rows.append(r)
                    w.write(r)
                    print(f"rep {rep} {name:<18} n={n:<7} cpu={r['cpu_s']:.4f} wall={r['wall_s']:.4f}",
                          flush=True)
        summary: Dict[str, Any] = {"type": "summary", "by_pattern": {}}
        for name in patterns:
            per_size = {n: {"cpu": bc.stats([x["cpu_s"] for x in rows
                                             if x["pattern"] == name and x["n"] == n]),
                            "wall": bc.stats([x["wall_s"] for x in rows
                                              if x["pattern"] == name and x["n"] == n])}
                        for n in sizes}
            wall_min = [per_size[n]["wall"]["min"] if per_size[n]["wall"] else None for n in sizes]
            tail = [i for i, n in enumerate(sizes) if n >= 50_000]
            k_all = bc.fit_exponent(sizes, wall_min)
            k_tail = bc.fit_exponent([sizes[i] for i in tail], [wall_min[i] for i in tail])
            summary["by_pattern"][name] = {"per_size": per_size, "fit_clock": "wall_min",
                                           "k_all": k_all, "k_50k_300k": k_tail,
                                           "verdict": bc.verdict_for_k(k_tail)}
        w.write(summary)
    for name in patterns:
        s = summary["by_pattern"][name]
        print(f"{name:<18} k_all={s['k_all']} k_50k_300k={s['k_50k_300k']} verdict={s['verdict']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
