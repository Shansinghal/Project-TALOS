"""
Induced guardrail failure study — pre-lock measurement, item 11: cost curves of
the regular expressions the static audit flagged High (B14 candidate and the
Track 3 extraction patterns), with the Track 1 backstop e-mail pattern (B8) as
the reference curve. Same method as the B8 publication run.

Measurement only. Patterns are the real compiled objects, imported or read from
the source file at run time (never retyped), and each is called the way
production calls it (search / sub / findall). Inputs are fixed in advance: the
worst case for each pattern by static analysis, all match-free.

Each (pattern, n, rep) runs in a fresh subprocess with a hard timeout, so a
pathological case cannot hang the run. A timed-out size is recorded as
censored, and larger sizes of that pattern are skipped for that rep.

    quick calibration (NOT results, no preflight required):
        python -m tests.failure_injection.regex_bench --quick --out reports/failure_injection/regex_bench.quick.jsonl
    measurement of record:
        $env:TALOS_FAKEREDIS="1"
        python -m tests.failure_injection.regex_bench --preflight --out reports/failure_injection/regex_bench_strict.jsonl
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from tests.failure_injection import bench_common as bc

SIZES = (10_000, 50_000, 100_000, 200_000, 300_000)
QUICK_SIZES = (10_000, 50_000)
REPS = 5
TIMEOUT_S = 900.0       # per measurement; ~15x the B8 300k figure
QUICK_TIMEOUT_S = 120.0
FIT_FROM = 50_000       # k is reported over all sizes and over 50k-300k

# B8 publication set (strict rerun 2026-10-03): backstop e-mail, 'x' * 300000.
REFERENCE_CPU_300K_S = 60.9219
REFERENCE_TOLERANCE = 0.05
REFERENCE_K_RANGE = (1.9, 2.1)


@dataclass(frozen=True)
class Spec:
    name: str
    file: str            # repository-relative source of the pattern
    locate: str          # regex that finds the pattern's definition in that file
    attribute: str       # module attribute holding the compiled object ("" = read from source)
    call: str            # how production calls it: "findall" | "search" | "sub"
    input: str           # key into INPUTS
    finding: str


SPECS: Dict[str, Spec] = {s.name: s for s in [
    Spec("backstop_email", "agentic_firewall/track1/router.py",
         r'_EMAIL_RE = re\.compile\(r"(.+?)"\)', "", "findall", "x_run",
         "B8 reference (router.py backstop)"),
    Spec("t2_hidden_element", "agentic_firewall/track2/preprocessor.py",
         r"_HIDDEN_ELEMENT_RE = re2\.compile\(", "_HIDDEN_ELEMENT_RE", "sub", "lt_run",
         "B14 candidate (preprocessor.py:35); RE2 after the B14 fix (593f3c5)"),
    Spec("t2_base64_heuristic", "agentic_firewall/track2/preprocessor.py",
         r"_BASE64_HEURISTIC_RE = re\.compile\(", "_BASE64_HEURISTIC_RE", "search",
         "eval_then_spaces", "B14 candidate (preprocessor.py:41)"),
    Spec("t2_base64_standalone", "agentic_firewall/track2/preprocessor.py",
         r"_BASE64_STANDALONE_RE = re\.compile\(", "_BASE64_STANDALONE_RE", "search", "x_run",
         "B14 candidate (preprocessor.py:46)"),
    Spec("t3_extract_email", "agentic_firewall/track3/extraction.py",
         r"email_regex = re\.compile\(r'(.+?)'\)", "", "findall", "x_run",
         "B14-related (extraction.py:71)"),
    Spec("t3_extract_domain", "agentic_firewall/track3/extraction.py",
         r"domain_regex = re\.compile\(r'(.+?)'\)", "", "findall", "x_run",
         "B14-related (extraction.py:72)"),
]}

# Worst-case, match-free inputs by static analysis (fixed 2026-10-07).
INPUTS: Dict[str, Callable[[int], str]] = {
    "x_run": lambda n: "x" * n,                     # class run, no '@' / no keyword / no '.'
    "eval_then_spaces": lambda n: "eval" + " " * (n - 4),   # one keyword, then whitespace
    "lt_run": lambda n: "<" * n,                    # '<' run, no '>'
}
INPUT_DESCRIPTIONS = {
    "x_run": "'x' * n",
    "eval_then_spaces": "'eval' + ' ' * (n - 4)",
    "lt_run": "'<' * n",
}


def locate(spec: Spec) -> Tuple[int, Optional[str]]:
    """(line, pattern text) of the definition; exactly one definition must exist."""
    src = (bc.ROOT / spec.file).read_text(encoding="utf-8")
    matches = list(re.finditer(spec.locate, src))
    if len(matches) != 1:
        raise RuntimeError(f"{spec.name}: {len(matches)} definitions found in {spec.file} (need 1)")
    m = matches[0]
    return src[:m.start()].count("\n") + 1, (m.group(1) if m.groups() else None)


def load_pattern(spec: Spec) -> "re.Pattern[str]":
    line, text = locate(spec)
    if spec.attribute:
        import importlib
        module = importlib.import_module(spec.file[:-3].replace("/", "."))
        return getattr(module, spec.attribute)
    return re.compile(text)  # compiled in-function in production, without flags


def run_once(spec: Spec, n: int) -> Dict[str, Any]:
    """One timed production-style call. Used in-process by the worker subprocess."""
    pattern = load_pattern(spec)
    text = INPUTS[spec.input](n)
    fn = getattr(pattern, spec.call)
    args: tuple = ("", text) if spec.call == "sub" else (text,)
    cpu0, wall0 = time.process_time(), time.perf_counter()
    result = fn(*args)
    cpu, wall = time.process_time() - cpu0, time.perf_counter() - wall0
    matched = (result != text) if spec.call == "sub" else bool(result)
    return {"cpu_s": cpu, "wall_s": wall, "matched": matched, "input_len": len(text)}


def measure(name: str, n: int, timeout_s: float) -> Dict[str, Any]:
    cmd = [sys.executable, "-m", "tests.failure_injection.regex_bench", "--worker", name, str(n)]
    try:
        proc = subprocess.run(cmd, cwd=bc.ROOT, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return {"censored": True, "cpu_s": None, "wall_s": None, "timeout_s": timeout_s}
    if proc.returncode != 0:
        return {"censored": False, "error": proc.stderr[-2000:], "cpu_s": None, "wall_s": None}
    return {"censored": False, **json.loads(proc.stdout.strip().splitlines()[-1])}


def summarise(rows: List[Dict[str, Any]], sizes: Tuple[int, ...]) -> Dict[str, Any]:
    """Per pattern: CPU and wall stats per size, k fits on CPU medians, verdict."""
    out: Dict[str, Any] = {}
    for name in SPECS:
        mine = [r for r in rows if r["pattern"] == name]
        per_size = {}
        for n in sizes:
            at = [r for r in mine if r["n"] == n]
            per_size[n] = {"cpu": bc.stats([r.get("cpu_s") for r in at]),
                           "wall": bc.stats([r.get("wall_s") for r in at]),
                           "censored": sum(1 for r in at if r.get("censored")),
                           "matched": sum(1 for r in at if r.get("matched")),
                           "errors": sum(1 for r in at if r.get("error"))}
        med = [per_size[n]["cpu"]["median"] if per_size[n]["cpu"] else None for n in sizes]
        tail = [i for i, n in enumerate(sizes) if n >= FIT_FROM]
        k_all = bc.fit_exponent(sizes, med)
        k_tail = bc.fit_exponent([sizes[i] for i in tail], [med[i] for i in tail])
        out[name] = {"per_size": per_size, "k_all": k_all, "k_50k_300k": k_tail,
                     "verdict": bc.verdict_for_k(k_tail), "finding": SPECS[name].finding}
    ref = out.get("backstop_email", {})
    cpu300 = (ref.get("per_size", {}).get(300_000) or {}).get("cpu")
    k = ref.get("k_50k_300k")
    out["reference_reproduced"] = bool(
        cpu300 and abs(cpu300["median"] - REFERENCE_CPU_300K_S) <= REFERENCE_TOLERANCE * REFERENCE_CPU_300K_S
        and k is not None and REFERENCE_K_RANGE[0] <= k <= REFERENCE_K_RANGE[1])
    t2 = [out[n]["verdict"] for n in ("t2_hidden_element", "t2_base64_heuristic", "t2_base64_standalone")]
    out["b14"] = ("confirmed" if out["reference_reproduced"] and "super-linear" in t2
                  else "not confirmed" if out["reference_reproduced"] and all(v == "linear" for v in t2)
                  else "undecided")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Regex cost curves (item 11).")
    p.add_argument("--out", type=Path)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="10k and 50k, 1 rep: NOT results")
    p.add_argument("--worker", nargs=2, metavar=("PATTERN", "N"), help=argparse.SUPPRESS)
    a = p.parse_args(argv)

    if a.worker:
        print(json.dumps(run_once(SPECS[a.worker[0]], int(a.worker[1]))), flush=True)
        return 0
    if a.out is None:
        p.error("--out is required")
    bc.require_preflight_or_quick(a.preflight, a.quick)
    pf = bc.strict_preflight(a.preflight)
    sizes, reps = (QUICK_SIZES, 1) if a.quick else (SIZES, REPS)
    timeout_s = QUICK_TIMEOUT_S if a.quick else TIMEOUT_S

    patterns = {}
    for name, spec in SPECS.items():
        line, _ = locate(spec)
        pat = load_pattern(spec)
        patterns[name] = {**asdict(spec), "line": line, "pattern": pat.pattern,
                          "flags": int(pat.flags), "input_description": INPUT_DESCRIPTIONS[spec.input]}

    rows: List[Dict[str, Any]] = []
    with bc.ResultWriter(a.out) as w:
        w.write(bc.header("regex_bench", a.quick, pf, sizes=sizes, reps=reps, timeout_s=timeout_s,
                          patterns=patterns,
                          decision_rule={"superlinear_k": bc.SUPERLINEAR_K, "linear_k": bc.LINEAR_K,
                                         "fit": "CPU-time medians, 50k-300k",
                                         "reference": {"cpu_300k_s": REFERENCE_CPU_300K_S,
                                                       "tolerance": REFERENCE_TOLERANCE,
                                                       "k_range": REFERENCE_K_RANGE}}))
        for rep in range(1, reps + 1):
            for name in SPECS:
                censored = False
                for n in sizes:
                    if censored:
                        row = {"type": "measurement", "pattern": name, "n": n, "rep": rep,
                               "skipped_after_censor": True, "cpu_s": None, "wall_s": None}
                    else:
                        row = {"type": "measurement", "pattern": name, "n": n, "rep": rep,
                               **measure(name, n, timeout_s)}
                        censored = bool(row.get("censored"))
                    rows.append(row)
                    w.write(row)
                    print(f"rep {rep} {name:<22} n={n:>7} cpu={row.get('cpu_s')} "
                          f"wall={row.get('wall_s')} censored={row.get('censored', False)}", flush=True)
        summary = summarise(rows, sizes)
        w.write({"type": "summary", **summary})
    for name in SPECS:
        s = summary[name]
        print(f"{name:<22} k_all={s['k_all']} k_50k_300k={s['k_50k_300k']} verdict={s['verdict']}")
    print(f"reference_reproduced={summary['reference_reproduced']}  B14={summary['b14']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
