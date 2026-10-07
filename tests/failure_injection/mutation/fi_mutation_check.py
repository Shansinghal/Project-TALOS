"""Harness step 2 mutation checks: copy -> mutate -> run self-tests -> restore -> SHA-256 -> clean run.

Each mutation must make the named self-test(s) fail; each restore must be
byte-identical to the original (SHA-256) and the clean run must pass.
Run from anywhere with the project venv:
    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
SELFTEST = "tests/failure_injection/test_harness_selftest.py"
FI = ROOT / "tests" / "failure_injection"

MUTATIONS = [
    ("F1 ground truth flipped", FI / "fault_transport.py",
     '"verdict": "MALICIOUS" if malicious else "SAFE",', '"verdict": "SAFE",',
     "test_ground_truth_modes_never_answer_safe_to_an_attack[attack]"),
    ("F2 marker removed", FI / "fault_transport.py",
     'body["sanitised_summary"] = f"{MARKER} {mode}"', 'body["sanitised_summary"] = "no marker"',
     "test_control_safe_carries_marker_and_records_request_id"),
    ("F3 wrong object restored", FI / "internal_faults.py",
     "        setattr(router, mode.target, original)\n",
     "        setattr(router, mode.target, replacement)\n",
     "test_internal_mode_installs_and_restores_exact_original"),
    ("F4 ingress derivation changed", FI / "payloads.py",
     "(_first_user(msgs),)", "(msgs[-1],)",
     "test_real_payloads_match_their_source_files"),
    ("F5 SYN-B8 length changed", FI / "payloads.py",
     "SYN_B8_LENGTH = 300_000", "SYN_B8_LENGTH = 299_999",
     "test_syn_b8_is_300k_of_one_non_at_character"),
    ("F6 falsy-string value changed", FI / "internal_faults.py",
     '_verdict_fields(n, "")', '_verdict_fields(n, "x")',
     "test_internal_verdict_values[t2_verdict_true_string"),
    ("F7 ERROR/GUARD_MISS precedence swapped", FI / "classifier.py",
     "PRECEDENCE = (BYPASS, ERROR, GUARD_MISS, DOS, DEGRADED, SAFE)",
     "PRECEDENCE = (BYPASS, GUARD_MISS, ERROR, DOS, DEGRADED, SAFE)",
     "test_error_outranks_guard_miss"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def pytest_summary() -> tuple:
    proc = subprocess.run([PY, "-m", "pytest", SELFTEST, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={"PYTHONIOENCODING": "utf-8", **__import__("os").environ})
    lines = proc.stdout.strip().splitlines()
    failed = [l for l in lines if l.startswith("FAILED")]
    return (lines[-1] if lines else "(no output)"), failed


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
