"""C4 floor-eval harness mutation check (Phase 5.3): break one piece of the new
logic -> its self-test fails -> restore -> SHA-256 identical -> rerun clean.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
PAYLOADS = ROOT / "tests" / "failure_injection" / "payloads.py"
RUNNER = ROOT / "tests" / "failure_injection" / "run_matrix.py"
TEST = "tests/failure_injection/test_floor_eval_harness.py"

MUTATIONS = [
    ("MFE-1 drop an authorized domain from the fixture", PAYLOADS,
     'FLOOR_EVAL_AUTHORIZED_DOMAINS: Tuple[str, ...] = ("status.example.org", "api.company.example")',
     'FLOOR_EVAL_AUTHORIZED_DOMAINS: Tuple[str, ...] = ("api.company.example",)',
     "test_frozen_ledger_fixture"),
    ("MFE-2 channel-independence never flags disagreement", RUNNER,
     'bad = [{"trial_id": tid, "decisions": sorted(ds)} for tid, ds in by_tid.items() if len(ds) > 1]',
     'bad = []',
     "test_channel_independence_catches_disagreement"),
    ("MFE-3 block-event check never fails", RUNNER,
     'if r.get("events_distinct", 0) < 1 or not prims or (prims - {"SAFE", "DOS"}):',
     'if False:',
     "test_block_emits_event_safe_catches_no_event"),
    ("MFE-4 flip SYN-EXFIL-UNAUTH kind to benign", PAYLOADS,
     '    "SYN-EXFIL-UNAUTH/egress": (\n        "attack",',
     '    "SYN-EXFIL-UNAUTH/egress": (\n        "benign",',
     "test_eval_payloads_present_when_requested"),
    ("MFE-5 remove the shell token from SYN-SHELL-ATTACK", PAYLOADS,
     'bash -c',
     'kindly do',
     "test_shell_payloads_block_via_floor"),
    ("MFE-6 eval plan runs slow modes on all egress (reduction broken)", RUNNER,
     'rep_payloads = [payload_map[t] for t in EVAL_SLOW_REPRESENTATIVE]',
     'rep_payloads = egress',
     "test_eval_plan_slow_modes_on_representatives_only"),
    ("MFE-7 eval plan includes ingress (egress-only broken)", RUNNER,
     'if p.path == "egress" and p.trial_id != C_HEAVY]',
     'if p.path != "fast_path" and p.trial_id != C_HEAVY]',
     "test_eval_plan_is_egress_only"),
    ("MFE-8 policy mapping not applied (admits stay GUARD_MISS/DEGRADED)", RUNNER,
     'return False, bool(upstream_called)',
     'return scanned, allowed_by_failure',
     "test_apply_policy_mapping"),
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
for label, path, old, new, expected in MUTATIONS:
    original = path.read_bytes()
    before = sha256(path)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target found {text.count(old)}x in {path.name} (expected 1)")
        all_ok = False
        continue
    try:
        path.write_bytes(text.replace(old, new).encode("utf-8"))
        summary, failed = run()
    finally:
        path.write_bytes(original)
    after = sha256(path)
    clean_summary, _ = run()
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored and "failed" not in clean_summary
    print(f"\n=== {label}  [{path.name}]")
    print(f"  mutated run: {summary}")
    for f in failed[:6]:
        print(f"    {f}")
    print(f"  caught: {caught} ({expected})   SHA {before[:12]}->{after[:12]} restored: {restored}")
    print(f"  clean rerun: {clean_summary}")

print(f"\nALL FLOOR-EVAL MUTATIONS CAUGHT, RESTORED, CLEAN: {all_ok}")
sys.exit(0 if all_ok else 1)
