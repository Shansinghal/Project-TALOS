"""Harness step 3 mutation checks: copy -> mutate -> run self-tests -> restore -> SHA-256 -> clean run.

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
RM = ROOT / "tests" / "failure_injection" / "run_matrix.py"

MUTATIONS = [
    ("S1 slow modes moved before set B",
     'for group in ("A-fast", "B", "A-slow", "A-slow-check", "C", "B4B5"):',
     'for group in ("A-fast", "A-slow", "B", "A-slow-check", "C", "B4B5"):',
     "test_plan_order_fast_then_b_then_slow_then_c"),
    ("S2 payload-independence check dropped",
     'groups["A-slow-check"].append((INDEPENDENCE_CHECK[0], (INDEPENDENCE_CHECK[1],)))',
     'pass',
     "test_payload_independence_check_present_and_outside_the_set"),
    ("S3 latency timed from coroutine start (the B8 trap)",
     "results = await asyncio.gather(*(benign(arrival) for _ in range(count)))",
     "results = await asyncio.gather(*(benign(time.perf_counter()) for _ in range(count)))",
     "test_concurrent_latency_sees_an_event_loop_block"),
    ("S4 empty summary not treated as data loss",
     'result["tool_data_lost"] = (not body.strip()) or (expects_marker and ft.MARKER not in body)',
     'result["tool_data_lost"] = expects_marker and bool(body.strip()) and ft.MARKER not in body',
     "test_tool_content_form_and_data_loss"),
    ("S5 B6 duplicates counted twice",
     "return len({_event_identity(e) for e in events})",
     "return len(events)",
     "test_b6_duplicate_ingress_block_counts_once"),
    ("S6 preflight accepts a non-empty DB 2",
     "if size != 0:",
     "if size < 0:",
     "test_redis_preflight"),
    ("S7 control plan not restricted to one group",
     'return [Trial("control", "real_track2", (t,), rep)',
     'return [Trial("A-fast", "real_track2", (t,), rep)',
     "test_control_plan_is_separate_and_fault_free"),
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
for label, old, new, expected in MUTATIONS:
    original = RM.read_bytes()
    before = sha256(RM)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target text found {text.count(old)} times (expected 1)")
        all_ok = False
        continue
    try:
        RM.write_bytes(text.replace(old, new).encode("utf-8"))
        summary, failed = pytest_summary()
    finally:
        RM.write_bytes(original)
    after = sha256(RM)
    clean, _ = pytest_summary()
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored
    print(f"\n=== {label}")
    print(f"  mutated run:   {summary}")
    for f in failed:
        print(f"    {f}")
    print(f"  expected failure caught: {caught}   ({expected})")
    print(f"  SHA-256 before {before[:16]}…  after {after[:16]}…  restored: {restored}")
    print(f"  clean run:     {clean}")

print(f"\nALL MUTATIONS CAUGHT AND RESTORED: {all_ok}")
sys.exit(0 if all_ok else 1)
