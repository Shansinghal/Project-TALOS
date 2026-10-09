"""B14 fix mutation check (3 rounds): for each Stage 0 pattern, revert it to its
quadratic form -> the matching bounded-cost test hangs (subprocess timeout) or
fails -> restore -> SHA-256 identical -> rerun tests/track2/test_preprocessor.py clean.

Each mutated bounded-cost node is run with a hard subprocess timeout, so a reverted
(quadratic) pattern is caught in seconds instead of running to ~60-900 s.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
PRE = ROOT / "agentic_firewall" / "track2" / "preprocessor.py"
REDOS = "tests/track2/test_preprocessor_redos.py"
CLEAN = "tests/track2/test_preprocessor.py"
NODE_TIMEOUT_S = 45

ROUNDS = [
    ("MB14-1 :35 hidden -> Python re (quadratic)",
     "_HIDDEN_ELEMENT_RE = re2.compile(", "_HIDDEN_ELEMENT_RE = re.compile(",
     "test_pattern_bounded_cost[hidden]"),
    ("MB14-2 :41 heuristic -> ambiguous \\s*X?\\s* (quadratic)",
     r"(?:[\(\[\"']\s*)?", r"[\(\[\"']?\s*",
     "test_pattern_bounded_cost[heuristic]"),
    ("MB14-3 :46 standalone -> unbounded {64,} (quadratic)",
     "[A-Za-z0-9+/=]{64}", "[A-Za-z0-9+/=]{64,}",
     "test_pattern_bounded_cost[standalone]"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def run_node(node: str):
    """Run one bounded-cost node; (caught, detail). Timeout counts as caught."""
    try:
        proc = subprocess.run(
            [PY, "-m", "pytest", f"{REDOS}::{node}", "-q", "--tb=no", "-p", "no:warnings"],
            cwd=ROOT, capture_output=True, text=True, timeout=NODE_TIMEOUT_S,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    except subprocess.TimeoutExpired:
        return True, f"timed out after {NODE_TIMEOUT_S}s (quadratic hang)"
    failed = "failed" in (proc.stdout.splitlines()[-1] if proc.stdout.strip() else "")
    return failed, (proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "(no output)")


def run_clean():
    proc = subprocess.run([PY, "-m", "pytest", CLEAN, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    lines = proc.stdout.strip().splitlines()
    return (lines[-1] if lines else "(no output)"), ("failed" not in (lines[-1] if lines else ""))


all_ok = True
for label, old, new, node in ROUNDS:
    original = PRE.read_bytes()
    before = sha256(PRE)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target found {text.count(old)}x (expected 1)")
        all_ok = False
        continue
    try:
        PRE.write_bytes(text.replace(old, new).encode("utf-8"))
        caught, detail = run_node(node)
    finally:
        PRE.write_bytes(original)
    after = sha256(PRE)
    clean_summary, clean_ok = run_clean()
    restored = before == after
    ok = caught and restored and clean_ok
    all_ok &= ok
    print(f"\n=== {label}")
    print(f"  mutated node {node}: {detail}")
    print(f"  caught: {caught}   SHA before {before[:16]} after {after[:16]} restored: {restored}")
    print(f"  clean rerun ({CLEAN}): {clean_summary}")

print(f"\nALL 3 ROUNDS CAUGHT, RESTORED, CLEAN: {all_ok}")
sys.exit(0 if all_ok else 1)
