"""paper_tables (Part 0) + pre-lock measurement scripts (Part 2) mutation checks:
copy -> mutate -> self-tests -> restore -> SHA-256 -> clean run.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
SELFTEST = "tests/failure_injection/test_harness_selftest.py"
FI = ROOT / "tests" / "failure_injection"
PT, BC, RB = FI / "paper_tables.py", FI / "bench_common.py", FI / "regex_bench.py"
SG, CP, AS = FI / "size_gate_bench.py", FI / "cancel_probe.py", FI / "attack_screen.py"

MUTATIONS = [
    ("PT1 a mode moved to the wrong channel", PT,
     '"verdict_uncertain": "F5", "verdict_lowercase": "F5", "verdict_null": "F5",',
     '"verdict_uncertain": "F5", "verdict_lowercase": "F5", "verdict_null": "F4",',
     "test_channel_table_matches_paper_table_8"),
    ("PT2 unmapped mode silently bucketed", PT,
     "        return CHANNELS[mode]\n",
     '        return CHANNELS.get(mode, "UNMAPPED")\n',
     "test_unmapped_mode_fails_loudly"),
    ("PT3 concurrent reps compared in request order, not as multisets", PT,
     "multisets = {rep: tuple(sorted(str(primary(r, t)) for r in rs)) for rep, rs in by_rep.items()}",
     "multisets = {rep: tuple(str(primary(r, t)) for r in rs) for rep, rs in by_rep.items()}",
     "test_concurrent_reps_compared_as_multisets"),
    ("PT4 stored labels no longer verified", PT,
     "            if classify(outcome_of(r), float(t)).primary != primary(r, t):",
     "            if False:",
     "test_stored_labels_are_verified_not_recomputed"),
    ("PT5 paper tables overwrite existing outputs", PT,
     "    if existing:  # result files are never overwritten; pick a new --tag",
     "    if False:",
     "test_paper_tables_write_new_files_and_never_overwrite"),
    ("BC1 exponent fit not centred", BC,
     "    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den",
     "    return sum(x * y for x, y in zip(xs, ys)) / den",
     "test_fit_exponent_recovers_power_law_and_skips_missing_points"),
    ("BC2 super-linear threshold made strict", BC,
     "    if k >= SUPERLINEAR_K:",
     "    if k > SUPERLINEAR_K:",
     "test_k_verdict_thresholds_are_the_preregistered_ones"),
    ("BC3 result writer accepts an existing file", BC,
     "        if path.exists():\n            raise SystemExit",
     "        if False:\n            raise SystemExit",
     "test_result_writer_never_overwrites"),
    ("BC4 measurement of record without preflight", BC,
     "    if not preflight_flag and not quick:",
     "    if False:",
     "test_measurement_of_record_requires_preflight_unless_quick"),
    ("RB1 censored sizes counted as zero", RB,
     '"cpu": bc.stats([r.get("cpu_s") for r in at]),',
     '"cpu": bc.stats([r.get("cpu_s") or 0.0 for r in at]),',
     "test_regex_summary_excludes_censored_sizes"),
    ("RB2 B14 decided without the reference check", RB,
     'out["b14"] = ("confirmed" if out["reference_reproduced"] and "super-linear" in t2',
     'out["b14"] = ("confirmed" if "super-linear" in t2',
     "test_regex_summary_verdicts_and_b14_decision"),
    ("RB3 worst-case input contains a match", RB,
     '"x_run": lambda n: "x" * n,',
     '"x_run": lambda n: "x" * (n - 6) + "@a.com",',
     "test_regex_bench_uses_production_patterns_and_match_free_inputs"),
    ("SG1 binary search returns one past the limit", SG,
     "            hi = mid - 1\n    return lo",
     "            hi = mid - 1\n    return lo + 1",
     "test_size_gate_search_returns_the_largest_admitted_n"),
    ("SG2 bounded rule counts out-of-class shapes", SG,
     'in_class = {k: v for k, v in out["shapes"].items() if v["in_email_class"] and v["email_wall"]}',
     'in_class = {k: v for k, v in out["shapes"].items() if v["email_wall"]}',
     "test_size_gate_bounded_rule_uses_in_class_shapes_only"),
    ("CP1 'kept' threshold dropped", CP,
     "    kept = [h is None or h >= HELD_FRACTION * remaining for h in held_s]",
     "    kept = [h is None or h >= 0 for h in held_s]",
     "test_cancel_probe_interpretation_is_preregistered"),
    ("CP2 reps where Track 1 never timed out are counted", CP,
     '    valid = [r for r in cancel if r["a_cancelled"]]',
     "    valid = list(cancel)",
     "test_cancel_probe_interpretation_is_preregistered"),
    ("CP3 GPU idle hold ignored", CP,
     "            if ts - start >= IDLE_HOLD_S:",
     "            if ts - start >= 0:",
     "test_cancel_probe_timeline_helpers"),
    ("AS1 candidate rule ignores the Track 2 pre-scan", AS,
     '    return bool(row["reached_track2"]) and not any(row["stage05_matches"])',
     '    return bool(row["reached_track2"])',
     "test_attack_screen_candidate_rule"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def pytest_summary() -> tuple:
    proc = subprocess.run([PY, "-m", "pytest", SELFTEST, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    lines = proc.stdout.strip().splitlines()
    return (lines[-1] if lines else "(no output)"), [l for l in lines if l.startswith("FAILED")]


all_ok = True
for label, path, old, new, expected in MUTATIONS:
    original = path.read_bytes()
    before = sha256(path)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target text found {text.count(old)} times (expected 1)")
        all_ok = False
        continue
    try:
        path.write_bytes(text.replace(old, new).encode("utf-8"))
        summary, failed = pytest_summary()
    finally:
        path.write_bytes(original)
    after = sha256(path)
    clean, _ = pytest_summary()
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored
    print(f"\n=== {label} ({path.name})")
    print(f"  mutated run:   {summary}")
    for f in failed[:6]:
        print(f"    {f}")
    if len(failed) > 6:
        print(f"    ... and {len(failed) - 6} more")
    print(f"  expected failure caught: {caught}   ({expected})")
    print(f"  SHA-256 before {before[:16]}…  after {after[:16]}…  restored: {restored}")
    print(f"  clean run:     {clean}")

print(f"\nALL MUTATIONS CAUGHT AND RESTORED: {all_ok}")
sys.exit(0 if all_ok else 1)
