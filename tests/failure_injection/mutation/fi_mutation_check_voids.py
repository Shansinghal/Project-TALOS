"""Void detection / rerun / merge / sleep preflight / decided_by mutation checks:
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
VD, MG, RM, PF = FI / "voids.py", FI / "merge.py", FI / "run_matrix.py", FI / "preflight.py"

MUTATIONS = [
    ("V1 budget tolerance removed (valid timeouts become void)", VD,
     "if latency is not None and latency > budget_s + BUDGET_TOLERANCE_S:",
     "if latency is not None and latency > budget_s:",
     "test_void_rules"),
    ("V2 idle-CPU condition removed (CPU-bound long trials become void)", VD,
     "    if (wall is not None and ratio is not None and ratio < IDLE_CPU_RATIO\n",
     "    if (wall is not None and ratio is not None\n",
     "test_void_rules"),
    ("V3 an outcome field leaks into the void decision", VD,
     "    reasons: List[str] = []\n",
     '    reasons: List[str] = ["outcome"] if row.get("http_status") == 403 else []\n',
     "test_void_detection_never_reads_outcomes"),
    ("V4 missing-frequency rule removed", VD,
     'if tel.get("cpu_pct_total") is None or tel.get("cpu_pct_busiest") is None:',
     "if False:",
     "test_void_rules"),
    ("R1 rerun accepts keys that are not in the plan", RM,
     "    if unknown:\n        raise SystemExit(f\"Refusing to rerun:",
     "    if False:\n        raise SystemExit(f\"Refusing to rerun:",
     "test_select_rerun_exact_keys_in_plan_order_and_rejects_unknown"),
    ("R2 rerun may write into a non-supplement file", RM,
     'if first.get("type") in ("header", "resume") and first.get("supplement") is not True:',
     "if False:",
     "test_rerun_target_must_be_new_or_a_supplement"),
    ("M1 merge lets a valid trial be replaced", MG,
     "    if not_void:\n",
     "    if False:\n",
     "test_merge_refuses_to_replace_a_trial_that_was_not_void"),
    ("M2 merge output not deterministic", MG,
     'out.write_text("".join(json.dumps(l, sort_keys=True, default=str) + "\\n" for l in lines),',
     'out.write_text("".join(json.dumps({**l, "t": __import__("time").perf_counter()}, sort_keys=True, default=str) + "\\n" for l in lines),',
     "test_merge_files_is_byte_deterministic_and_keeps_inputs"),
    ("M3 merge overwrites an existing field", MG,
     '                    out.setdefault("merge_source", "supplement")',
     '                    out["merge_source"] = "supplement"',
     "test_merge_never_overwrites_existing_fields"),
    ("S1 sleep timeout not checked", PF,
     'check("standby_timeout_ac_zero", standby_ac_s == 0, standby_ac_s)',
     'check("standby_timeout_ac_zero", True, standby_ac_s)',
     "test_preflight_aborts_when_sleep_is_enabled"),
    ("S2 DC value parsed instead of AC", PF,
     'r"Current AC Power Setting Index:\\s*0x([0-9a-fA-F]+)"',
     'r"Current DC Power Setting Index:\\s*0x([0-9a-fA-F]+)"',
     "test_ac_timeout_parsed_from_real_powercfg_output"),
    ("S3 wslservice back on the watched list", PF,
     'WATCHED_EXACT = ("docker desktop.exe", "msedge.exe")',
     'WATCHED_EXACT = ("docker desktop.exe", "wslservice.exe", "msedge.exe")',
     "test_preflight_ignores_idle_wsl_service_but_not_the_vm"),
    ("D1 Track 2 pre-scan merged back into track2_verdict", RM,
     'if reason.startswith("Heuristic pre-scan match") or category == "HEURISTIC_MATCH":',
     "if False:",
     "test_decided_by"),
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
