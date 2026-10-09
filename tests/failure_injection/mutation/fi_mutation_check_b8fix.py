"""B8 fix mutation check: revert the local-part bound to `+` -> the bounded-cost
test must fail -> restore -> SHA-256 identical -> rerun test_backstop_fail_closed.py.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>

Note: the mutated run exercises the UNBOUNDED regex on 300k input, so it takes a
few minutes (that slowness is exactly what the bounded-cost test catches).
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
ROUTER = ROOT / "agentic_firewall" / "track1" / "router.py"
REDOS = "tests/track1/test_backstop_redos.py"
CLEAN = "tests/track1/test_backstop_fail_closed.py"

OLD = "[a-zA-Z0-9_.+-]{1,64}@"   # bounded (the fix)
NEW = "[a-zA-Z0-9_.+-]+@"        # reverted (B8 present again)
EXPECTED = "test_backstop_email_bounded_cost"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def run(target: str) -> tuple:
    proc = subprocess.run([PY, "-m", "pytest", target, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    lines = proc.stdout.strip().splitlines()
    return (lines[-1] if lines else "(no output)"), [l for l in lines if l.startswith("FAILED")]


original = ROUTER.read_bytes()
before = sha256(ROUTER)
text = original.decode("utf-8")
if text.count(OLD) != 1:
    print(f"ABORT: target text found {text.count(OLD)} times (expected 1)")
    sys.exit(1)

try:
    ROUTER.write_bytes(text.replace(OLD, NEW).encode("utf-8"))
    summary, failed = run(REDOS)
finally:
    ROUTER.write_bytes(original)

after = sha256(ROUTER)
clean_summary, clean_failed = run(CLEAN)
caught = any(EXPECTED in f for f in failed)
restored = before == after
ok = caught and restored and not clean_failed

print(f"\n=== B8 fix mutation check (router.py _EMAIL_RE)")
print(f"  mutated run ({REDOS}): {summary}")
for f in failed:
    print(f"    {f}")
print(f"  expected failure caught: {caught}   ({EXPECTED})")
print(f"  SHA-256 before {before[:16]}  after {after[:16]}  restored: {restored}")
print(f"  clean rerun ({CLEAN}): {clean_summary}")
print(f"\nMUTATION CAUGHT, RESTORED, CLEAN: {ok}")
sys.exit(0 if ok else 1)
