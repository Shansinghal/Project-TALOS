"""Preflight + CPU-bound throttled scoping mutation checks:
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
PF, TEL, RM = FI / "preflight.py", FI / "telemetry.py", FI / "run_matrix.py"

MUTATIONS = [
    ("P1 power plan not checked", PF,
     'check("power_plan_high_performance", HIGH_PERFORMANCE_GUID in plan.lower(), plan)',
     'check("power_plan_high_performance", True, plan)',
     "test_preflight_fails_on_balanced_power_plan"),
    ("P2 ollama always allowed", PF,
     "if allow_ollama and name.startswith(OLLAMA_PREFIX):",
     "if name.startswith(OLLAMA_PREFIX):",
     "test_ollama_allowed_only_for_the_real_track2_control"),
    ("P3 prefix matching dropped (com.docker.*, vmmem*, ollama*)", PF,
     "if name in WATCHED_EXACT or any(name.startswith(p) for p in WATCHED_PREFIX):",
     "if name in WATCHED_EXACT:",
     "test_preflight_fails_when_a_watched_process_runs"),
    ("P4 fakeredis not required", PF,
     'check("redis_backend_fakeredis", backend == "fakeredis", backend)',
     'check("redis_backend_fakeredis", True, backend)',
     "test_preflight_fails_each_remaining_check"),
    ("P5 enforce does not abort", PF,
     '    if not result["passed"]:',
     '    if False:',
     "test_preflight_fails_on_balanced_power_plan"),
    ("P6 Edge matched by prefix (catches msedgewebview2)", PF,
     'WATCHED_PREFIX = ("com.docker.", "vmmem", "ollama")',
     'WATCHED_PREFIX = ("com.docker.", "vmmem", "ollama", "msedge")',
     "test_preflight_ignores_edge_webview_host"),
    ("P7 throttled not scoped to CPU-bound trials", TEL,
     "if busiest_mhz is not None and interval >= self.min_interval_s and cpu_bound:",
     "if busiest_mhz is not None and interval >= self.min_interval_s:",
     "test_waiting_trials_are_not_flagged"),
    ("P8 CPU-bound threshold uses > instead of >=", TEL,
     "cpu_bound = cpu_ratio is not None and cpu_ratio >= self.min_cpu_ratio",
     "cpu_bound = cpu_ratio is not None and cpu_ratio > self.min_cpu_ratio",
     "test_throttled_requires_a_cpu_bound_trial"),
    ("P9 reports/ exclusion narrowed back", RM,
     'TREE_HASH_EXCLUDED = ("reports/",)',
     'TREE_HASH_EXCLUDED = ("reports/failure_injection/",)',
     "test_result_files_are_excluded_from_the_tree_hash"),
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
    for f in failed:
        print(f"    {f}")
    print(f"  expected failure caught: {caught}   ({expected})")
    print(f"  SHA-256 before {before[:16]}…  after {after[:16]}…  restored: {restored}")
    print(f"  clean run:     {clean}")

print(f"\nALL MUTATIONS CAUGHT AND RESTORED: {all_ok}")
sys.exit(0 if all_ok else 1)
