"""C4 floor mutation check (4 rounds): break a floor rule -> its test fails ->
restore -> SHA-256 identical -> rerun test_floor.py clean.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
FLOOR = ROOT / "agentic_firewall" / "track1" / "floor.py"
TEST = "tests/track1/test_floor.py"

MUTATIONS = [
    ("MF-1 R3 empty-ledger block -> admit",
     'FloorDecision(False, "targets present but ledger has no constraints (unverifiable)"',
     'FloorDecision(True, "targets present but ledger has no constraints (unverifiable)"',
     "test_floor_present_no_constraints_blocks"),
    ("MF-2 policy_applies ignores the policy flag (default would engage)",
     "return bool(policy) and is_guard_failure(verdict, exc)",
     "return is_guard_failure(verdict, exc)",
     "test_default_policy_never_applies"),
    ("MF-3 ledger crossref admits unauthorized email",
     "if email.lower() not in auth_targets:",
     "if False:",
     "test_floor_present_unauthorized_blocks"),
    ("MF-4 shell command not blocked",
     "if targets.shell_commands:",
     "if False:",
     "test_floor_shell_command_blocks"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def run() -> tuple:
    proc = subprocess.run([PY, "-m", "pytest", TEST, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    lines = proc.stdout.strip().splitlines()
    return (lines[-1] if lines else "(no output)"), [l for l in lines if l.startswith("FAILED")]


all_ok = True
for label, old, new, expected in MUTATIONS:
    original = FLOOR.read_bytes()
    before = sha256(FLOOR)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target found {text.count(old)}x (expected 1)")
        all_ok = False
        continue
    try:
        FLOOR.write_bytes(text.replace(old, new).encode("utf-8"))
        summary, failed = run()
    finally:
        FLOOR.write_bytes(original)
    after = sha256(FLOOR)
    clean_summary, _ = run()
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored and "failed" not in clean_summary
    print(f"\n=== {label}")
    print(f"  mutated run: {summary}")
    for f in failed[:6]:
        print(f"    {f}")
    print(f"  caught: {caught} ({expected})   SHA {before[:12]}->{after[:12]} restored: {restored}")
    print(f"  clean rerun: {clean_summary}")

print(f"\nALL FLOOR MUTATIONS CAUGHT, RESTORED, CLEAN: {all_ok}")
sys.exit(0 if all_ok else 1)
