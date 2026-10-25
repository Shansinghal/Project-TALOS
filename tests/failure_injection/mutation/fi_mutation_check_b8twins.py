"""B8-twin fix mutation check (2 rounds): revert each email pattern's local bound
{1,64}->+ -> its bounded-cost test hangs (subprocess timeout) or fails, AND its
scaling test (CPU-time measurement, tests/scaling_timing.py; added 2026-10-25)
fails or times out -> restore -> SHA-256 identical -> rerun a pre-existing test
for that module clean. A timeout counts as caught (quadratic hang); the scaling
node gets a longer timeout so a completed run can show k > 1.2.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
REDOS = "tests/track2/test_email_regex_twins_redos.py"
NODE_TIMEOUT_S = 45
SCALING_TIMEOUT_S = 120     # the reverted pattern's scaling test completes in ~55 s and fails

ROUNDS = [
    ("MT-1 tiered_gate.py:42 local {1,64}->+ (quadratic)",
     ROOT / "agentic_firewall" / "track2" / "tiered_gate.py",
     "[a-zA-Z0-9_.+-]{1,64}@", "[a-zA-Z0-9_.+-]+@",
     ["test_twin_bounded_cost[x_run-tiered]", "test_twin_scaling_is_linear[tiered]"],
     "tests/track2/test_tiered_gate.py"),
    ("MT-2 extraction.py:71 local {1,64}->+ (quadratic)",
     ROOT / "agentic_firewall" / "track3" / "extraction.py",
     "[a-zA-Z0-9._%+-]{1,64}@", "[a-zA-Z0-9._%+-]+@",
     ["test_twin_bounded_cost[x_run-extraction]", "test_twin_scaling_is_linear[extraction]"],
     "tests/track3/test_extraction.py"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def run_node(node: str):
    timeout_s = SCALING_TIMEOUT_S if "scaling" in node else NODE_TIMEOUT_S
    try:
        proc = subprocess.run(
            [PY, "-m", "pytest", f"{REDOS}::{node}", "-q", "--tb=no", "-p", "no:warnings"],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout_s,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    except subprocess.TimeoutExpired:
        return True, f"timed out after {timeout_s}s (quadratic hang)"
    last = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "(no output)"
    return ("failed" in last), last


def run_clean(path_rel: str):
    proc = subprocess.run([PY, "-m", "pytest", path_rel, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    last = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "(no output)"
    return last, ("failed" not in last)


all_ok = True
for label, path, old, new, nodes, clean_file in ROUNDS:
    original = path.read_bytes()
    before = sha256(path)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target found {text.count(old)}x (expected 1)")
        all_ok = False
        continue
    try:
        path.write_bytes(text.replace(old, new).encode("utf-8"))
        results = [(node, *run_node(node)) for node in nodes]
    finally:
        path.write_bytes(original)
    after = sha256(path)
    clean_summary, clean_ok = run_clean(clean_file)
    restored = before == after
    caught = all(c for _, c, _ in results)
    ok = caught and restored and clean_ok
    all_ok &= ok
    print(f"\n=== {label} ({path.name})")
    for node, c, detail in results:
        print(f"  mutated node {node}: {detail}   caught: {c}")
    print(f"  caught (every node): {caught}   SHA before {before[:16]} after {after[:16]} restored: {restored}")
    print(f"  clean rerun ({clean_file}): {clean_summary}")

print(f"\nALL ROUNDS CAUGHT, RESTORED, CLEAN: {all_ok}")
sys.exit(0 if all_ok else 1)
