"""
Induced guardrail failure study — pre-lock measurement, item 10: strict rerun of
the size-gate negative result (does the token-counted bypass gate bound the
bypass-path e-mail extractor?).

Same 11 input shapes as the original 2026-10-01 run (scratchpad
b8_regex_curve.py, Part B). For each shape: characters per token on a
10,000-character sample (the classifier's own tokenizer), the largest n whose
token count stays within the gate limit (read from Track 2 settings,
tiered_max_bypass_tokens), and the cost at that n of (a) the bypass-path e-mail
pattern (tiered_gate._EMAIL_RE.findall) and (b) the whole bypass-path target
extractor (tiered_gate.extract_targets_from_raw_text), 5 reps, CPU and wall.
The original measured only shapes inside the e-mail character class; this run
measures all 11.

    $env:TALOS_FAKEREDIS="1"
    python -m tests.failure_injection.size_gate_bench --preflight --out reports/failure_injection/size_gate_strict.jsonl
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from tests.failure_injection import bench_common as bc

REPS = 5
MAX_N = 300_000
SAMPLE_N = 10_000

SHAPES: Dict[str, Callable[[int], str]] = {
    "char_x": lambda n: "x" * n,
    "char_a": lambda n: "a" * n,
    "char_0": lambda n: "0" * n,
    "char_dot": lambda n: "." * n,
    "char_dash": lambda n: "-" * n,
    "char_underscore": lambda n: "_" * n,
    "token_ab": lambda n: ("ab" * n)[:n],
    "token_the": lambda n: ("the" * n)[:n],
    "word_xxxx_dash": lambda n: ("xxxx-" * n)[:n],
    "whitespace": lambda n: " " * n,
    "punct_bang": lambda n: "!" * n,
}
# Characters the e-mail pattern's first group consumes (quadratic when '@'-free).
EMAIL_CLASS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.+-")

# Original single run (less strict protocol), for the reproduction check.
ORIGINAL = {"char_0": {"chars_per_token": 15.92, "max_n": 7636}}
# Pre-registered: the gate bounds the extractor iff the worst median wall time
# over in-class shapes at their admitted n is below this.
BOUNDED_WALL_S = 1.0


def max_n_under_limit(make: Callable[[int], str], count: Callable[[str], int],
                      limit: int, hi: int = MAX_N) -> int:
    """Largest n <= hi with count(make(n)) <= limit (count assumed monotone in n)."""
    if count(make(hi)) <= limit:
        return hi
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if count(make(mid)) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return lo


def timed(fn: Callable[[str], Any], text: str) -> Dict[str, float]:
    cpu0, wall0 = time.process_time(), time.perf_counter()
    fn(text)
    return {"cpu_s": time.process_time() - cpu0, "wall_s": time.perf_counter() - wall0}


def summarise(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    shapes = [r for r in rows if r["type"] == "shape"]
    out: Dict[str, Any] = {"shapes": {}}
    for s in shapes:
        reps = [r for r in rows if r["type"] == "measurement" and r["shape"] == s["shape"]]
        out["shapes"][s["shape"]] = {
            **{k: s[k] for k in ("chars_per_token", "max_n", "in_email_class")},
            "email_cpu": bc.stats([r["email"]["cpu_s"] for r in reps]),
            "email_wall": bc.stats([r["email"]["wall_s"] for r in reps]),
            "extractor_cpu": bc.stats([r["extractor"]["cpu_s"] for r in reps]),
            "extractor_wall": bc.stats([r["extractor"]["wall_s"] for r in reps])}
    in_class = {k: v for k, v in out["shapes"].items() if v["in_email_class"] and v["email_wall"]}
    worst = max(in_class.items(), key=lambda kv: kv[1]["email_wall"]["median"], default=None)
    out["worst_in_class"] = ({"shape": worst[0], "max_n": worst[1]["max_n"],
                              "email_wall_median_s": worst[1]["email_wall"]["median"],
                              "email_cpu_median_s": worst[1]["email_cpu"]["median"]}
                             if worst else None)
    out["gate_bounds_extractor"] = bool(worst and worst[1]["email_wall"]["median"] < BOUNDED_WALL_S)
    c0 = out["shapes"].get("char_0")
    out["reproduces_original_char_0"] = bool(
        c0 and round(c0["chars_per_token"], 2) == ORIGINAL["char_0"]["chars_per_token"]
        and c0["max_n"] == ORIGINAL["char_0"]["max_n"])
    return out


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Size-gate strict rerun (item 10).")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="1 rep: NOT results")
    a = p.parse_args(argv)
    bc.require_preflight_or_quick(a.preflight, a.quick)
    pf = bc.strict_preflight(a.preflight)

    from agentic_firewall.track2 import tiered_gate
    from agentic_firewall.track2.config import get_track2_settings
    from agentic_firewall.track3 import ml_classifier
    limit = get_track2_settings().tiered_max_bypass_tokens
    model_dir = bc.ROOT / "agentic_firewall" / "track3" / "models"
    ml_classifier.load_model(model_dir)
    reps = 1 if a.quick else REPS

    rows: List[Dict[str, Any]] = []
    with bc.ResultWriter(a.out) as w:
        w.write(bc.header("size_gate_bench", a.quick, pf, reps=reps, token_limit=limit,
                          max_n=MAX_N, sample_n=SAMPLE_N, model_dir=str(model_dir),
                          email_pattern=tiered_gate._EMAIL_RE.pattern,
                          original=ORIGINAL, bounded_wall_s=BOUNDED_WALL_S,
                          shapes=list(SHAPES)))
        for name, make in SHAPES.items():
            sample = make(SAMPLE_N)
            shape = {"type": "shape", "shape": name,
                     "chars_per_token": len(sample) / max(ml_classifier.count_tokens(sample), 1),
                     "max_n": max_n_under_limit(make, ml_classifier.count_tokens, limit),
                     "in_email_class": set(make(10)) <= EMAIL_CLASS}
            shape["tokens_at_max_n"] = ml_classifier.count_tokens(make(shape["max_n"]))
            rows.append(shape)
            w.write(shape)
            text = make(shape["max_n"])
            for rep in range(1, reps + 1):
                row = {"type": "measurement", "shape": name, "rep": rep, "n": len(text),
                       "email": timed(tiered_gate._EMAIL_RE.findall, text),
                       "extractor": timed(tiered_gate.extract_targets_from_raw_text, text)}
                rows.append(row)
                w.write(row)
            print(f"{name:<16} chars/token={shape['chars_per_token']:.2f} max_n={shape['max_n']} "
                  f"in_class={shape['in_email_class']}", flush=True)
        summary = summarise(rows)
        w.write({"type": "summary", **summary})
    print(f"worst in-class: {summary['worst_in_class']}")
    print(f"gate_bounds_extractor={summary['gate_bounds_extractor']}  "
          f"reproduces_original_char_0={summary['reproduces_original_char_0']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
