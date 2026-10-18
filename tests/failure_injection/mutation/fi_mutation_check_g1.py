"""G1 tool-field pass-through mutation check: break one piece of the fix -> its
test fails -> restore -> SHA-256 identical -> rerun a pre-existing test clean.

    <venv>\\Scripts\\python.exe tests\\failure_injection\\mutation\\fi_mutation_check_g1.py

Portable: the repo root is found from this file's location and the tests run
with the interpreter that runs this script (so it works on any machine/venv).
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PY = sys.executable
MAIN = ROOT / "agentic_firewall" / "main.py"
TEST = "tests/track1/test_tool_passthrough.py"
CLEAN = "tests/track1/test_entrypoint_fail_closed.py"

MUTATIONS = [
    ("MG1-1 pass-through not applied to the upstream call",
     "            **passthrough,\n",
     "",
     "test_tool_fields_forwarded_when_present"),
    ("MG1-2 allowlist bypassed (every other body field forwarded)",
     "field: body[field] for field in UPSTREAM_PASSTHROUGH_FIELDS if field in body",
     'field: body[field] for field in body if field not in ("model", "messages", "metadata")',
     "test_only_allowlisted_fields_forwarded"),
    ("MG1-3 absent fields added as defaults (pre-G1 call shape changed)",
     "field: body[field] for field in UPSTREAM_PASSTHROUGH_FIELDS if field in body",
     "field: body.get(field) for field in UPSTREAM_PASSTHROUGH_FIELDS",
     "test_request_without_fields_is_unchanged"),
    ("MG1-4 tool_choice dropped from the allowlist",
     '    "tool_choice",\n',
     "",
     "test_tool_fields_forwarded_when_present"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def run(target: str) -> tuple:
    proc = subprocess.run([PY, "-m", "pytest", target, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    lines = proc.stdout.strip().splitlines()
    return (lines[-1] if lines else "(no output)"), [l for l in lines if l.startswith("FAILED")]


all_ok = True
for label, old, new, expected in MUTATIONS:
    original = MAIN.read_bytes()
    before = sha256(MAIN)
    text = original.decode("utf-8")
    # Match regardless of the checkout's line endings (core.autocrlf).
    eol = "\r\n" if "\r\n" in text else "\n"
    old_t, new_t = old.replace("\n", eol), new.replace("\n", eol)
    if text.count(old_t) != 1:
        print(f"\n=== {label}: SKIPPED, target found {text.count(old_t)}x in main.py (expected 1)")
        all_ok = False
        continue
    try:
        MAIN.write_bytes(text.replace(old_t, new_t).encode("utf-8"))
        summary, failed = run(TEST)
    finally:
        MAIN.write_bytes(original)
    after = sha256(MAIN)
    clean_summary, _ = run(CLEAN)
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored and "failed" not in clean_summary
    print(f"\n=== {label}")
    print(f"  mutated run: {summary}")
    for f in failed[:6]:
        print(f"    {f}")
    print(f"  caught: {caught} ({expected})   SHA {before[:12]}->{after[:12]} restored: {restored}")
    print(f"  clean rerun ({Path(CLEAN).name}): {clean_summary}")

print(f"\nALL G1 MUTATIONS CAUGHT, RESTORED, CLEAN: {all_ok}")
sys.exit(0 if all_ok else 1)
