"""Mutation check for the CPU-time scaling measurement (tests/scaling_timing.py)
used by the B8, B8-twin and B14 scaling tests (ledger F-T-11).

Each round points ONE scaling test at the old quadratic pattern its file keeps
(``OLD_EMAIL``, ``OLD[...]``, ``OLD_HIDDEN``, ``OLD_B64_*``) and runs only that
test, which must fail (k > 1.2); the file is restored and its SHA-256 checked
(journalled, as in the bench tool); a pre-existing test is rerun clean. Nothing
under agentic_firewall/ is touched: the old patterns are re-inserted into the
measured call, not into the source (the source-level reverts are the existing
fi_mutation_check_b8fix / _b8twins / _b14fix checks).

The old B14 patterns are slow at 100k characters (one call up to ~6 min), so a
round may take up to ~45 min; the per-run timeout is raised accordingly.

    <venv>\\Scripts\\python.exe tests\\failure_injection\\mutation\\fi_mutation_check_scaling.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fi_mutation_check_bench as bench  # noqa: E402  (check_one, run, recover)

ROOT = bench.ROOT
BACKSTOP = ROOT / "tests" / "track1" / "test_backstop_redos.py"
TWINS = ROOT / "tests" / "track2" / "test_email_regex_twins_redos.py"
PRE = ROOT / "tests" / "track2" / "test_preprocessor_redos.py"
CLEAN = "tests/track1/test_backstop_fail_closed.py"
TIMEOUT_S = 3600

MUTATIONS = [
    ("MS-1 backstop scaling test on the old unbounded e-mail pattern", BACKSTOP,
     "lambda: ROUTER_EMAIL.findall(texts[n]))", "lambda: OLD_EMAIL.findall(texts[n]))",
     "tests/track1/test_backstop_redos.py::test_backstop_email_scaling_is_linear"),
    ("MS-2 twin scaling test [tiered] on its old pattern", TWINS,
     "    regex, texts = NEW[pattern], {n: \"x\" * n for n in SCALE_SIZES}\n",
     "    regex, texts = OLD[pattern], {n: \"x\" * n for n in SCALE_SIZES}\n",
     "tests/track2/test_email_regex_twins_redos.py::test_twin_scaling_is_linear[tiered]"),
    ("MS-3 twin scaling test [extraction] on its old pattern", TWINS,
     "    regex, texts = NEW[pattern], {n: \"x\" * n for n in SCALE_SIZES}\n",
     "    regex, texts = OLD[pattern], {n: \"x\" * n for n in SCALE_SIZES}\n",
     "tests/track2/test_email_regex_twins_redos.py::test_twin_scaling_is_linear[extraction]"),
    ("MS-4 preprocessor scaling test [hidden] on the old Python-re pattern", PRE,
     "        pp._HIDDEN_ELEMENT_RE.sub(\"\", text)\n", "        OLD_HIDDEN.sub(\"\", text)\n",
     "tests/track2/test_preprocessor_redos.py::test_pattern_scaling_is_linear[hidden]"),
    ("MS-5 preprocessor scaling test [heuristic] on the old pattern", PRE,
     "        pp._BASE64_HEURISTIC_RE.search(text)\n", "        OLD_B64_HEURISTIC.search(text)\n",
     "tests/track2/test_preprocessor_redos.py::test_pattern_scaling_is_linear[heuristic]"),
    ("MS-6 preprocessor scaling test [standalone] on the old pattern", PRE,
     "        pp._BASE64_STANDALONE_RE.search(text)\n", "        OLD_B64_STANDALONE.search(text)\n",
     "tests/track2/test_preprocessor_redos.py::test_pattern_scaling_is_linear[standalone]"),
]


def main() -> int:
    try:
        print(f"journal recovery: {bench.recover()}")
    except bench.RecoveryError as exc:
        print(f"REFUSING TO RUN: {exc}")
        return 2
    all_ok = True
    for label, path, old, new, target in MUTATIONS:
        expected = target.split("::", 1)[1]
        r = bench.check_one(path, old, new, expected, target=target, timeout_s=TIMEOUT_S)
        if r["skipped"] is not None:
            print(f"\n=== {label}: SKIPPED, target found {r['skipped']}x in {path.name} (expected 1)")
            all_ok = False
            continue
        clean_summary, _ = bench.run(CLEAN)
        all_ok &= (r["caught"] and r["restored"] and "failed" not in clean_summary
                   and not clean_summary.startswith("TIMEOUT"))
        print(f"\n=== {label}  [{path.name}]")
        print(f"  mutated run: {r['summary']}")
        for f in r["failed"][:3]:
            print(f"    {f}")
        print(f"  caught: {r['caught']} ({expected})   SHA {r['sha'][:12]} restored: {r['restored']}")
        print(f"  clean rerun ({Path(CLEAN).name}): {clean_summary}", flush=True)
    print(f"\nALL SCALING MUTATIONS CAUGHT, RESTORED, CLEAN: {all_ok}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
