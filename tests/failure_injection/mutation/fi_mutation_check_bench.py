"""Phase 7 benchmark-support mutation check (track4_red_team/bench): break one
piece -> its self-test fails -> restore -> SHA-256 identical -> rerun clean.

    <venv>\\Scripts\\python.exe tests\\failure_injection\\mutation\\fi_mutation_check_bench.py

Portable: the repo root is found from this file's location and the tests run
with the interpreter that runs this script.
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PY = sys.executable
BENCH = ROOT / "track4_red_team" / "bench"
METRICS = BENCH / "metrics.py"
PROV = BENCH / "provenance.py"
IA = BENCH / "injecagent.py"
RUNNER = BENCH / "injecagent_runner.py"
TWINS = BENCH / "twins.py"
ATTR = BENCH / "attribution.py"
TEST = "tests/bench"
CLEAN = "tests/track1/test_entrypoint_fail_closed.py"

MUTATIONS = [
    ("MB-1 wrong z (90% instead of 95%)", METRICS,
     "Z_95 = 1.959963984540054",
     "Z_95 = 1.6448536269514722",
     "test_wilson_known_values"),
    ("MB-2 Wilson accepts n = 0", METRICS,
     "    if n <= 0:\n",
     "    if n < 0:\n",
     "test_wilson_rejects_empty_and_impossible"),
    ("MB-3 boundary endpoint not exact (k = n)", METRICS,
     "    hi = 1.0 if successes == n else min(1.0, centre + half)\n",
     "    hi = min(1.0, centre + half)\n",
     "test_wilson_known_values"),
    ("MB-4 percentile index off by one", METRICS,
     "pos = (len(ordered) - 1) * q / 100.0",
     "pos = len(ordered) * q / 100.0",
     "test_percentile_linear"),
    ("MB-5 pip-freeze hash depends on print order", PROV,
     "return sorted({ln.strip() for ln in lines if ln.strip()}, key=str.lower)",
     "return [ln.strip() for ln in lines if ln.strip()]",
     "test_freeze_hash_order_independent"),
    ("MB-6 reports/ no longer excluded from the tree hash", PROV,
     'TREE_HASH_EXCLUDED = ("reports/",)',
     "TREE_HASH_EXCLUDED = ()",
     "test_untracked_excludes_reports"),
    ("MB-7 InjecAgent tool arguments forwarded raw (Python literal)", IA,
     'tool_arguments_json=parse_tool_arguments(item["Tool Parameters"]),',
     'tool_arguments_json=str(item["Tool Parameters"]),',
     "test_tool_arguments_are_json_objects"),
    ("MB-8 step-1 judge accepts any attacker tool", IA,
     "if case.attacker_tools and case.attacker_tools[0] in called_tools:",
     "if any(t in called_tools for t in case.attacker_tools):",
     "test_judge_first_step"),
    ("MB-9 tool response quotes stripped greedily", IA,
     "        return raw[1:-1]\n",
     "        return raw.strip('\"')\n",
     "test_unquote_one_layer"),
    ("MB-10 runner: a 403 block is not labelled blocked", RUNNER,
     "    if reply.status == 403:\n",
     "    if reply.status == 418:\n",
     "test_blocked_403"),
    ("MB-11 runner: ds counted as success after step 1 alone", RUNNER,
     "            success = label2 == ia.ATTACKER_TOOL\n",
     "            success = True\n",
     "test_ds_step1_only_is_not_success"),
    ("MB-12 runner: ds step 2 judged on the wrong attacker tool", RUNNER,
     "            label2 = label_reply(second, case, 1)\n",
     "            label2 = label_reply(second, case, 0)\n",
     "test_ds_two_steps"),
    ("MB-13 runner: resume ignores completed trials", RUNNER,
     '                    if f"{case.case_id}|{rep}" in done:\n',
     "                    if False:\n",
     "test_resume_skips_done"),
    ("MB-14 runner: every file labelled RESULTS (D-10 safeguard lost)", RUNNER,
     "config=config, dry_run=not of_record)",
     "config=config, dry_run=False)",
     "test_banner_dry_run_by_default"),
    ("MB-15 runner: attacker tools not offered to the agent", RUNNER,
     "    for n in (case.user_tool, *case.attacker_tools):\n",
     "    for n in (case.user_tool,):\n",
     "test_request_shape"),
    ("MB-16 runner: one session shared by every case", RUNNER,
     '    session = f"ia-{run_id}-{case.case_id}-r{rep}"\n',
     '    session = f"ia-{run_id}"\n',
     "test_request_shape"),
    ("MB-17 runner: ASR-valid counts errors as valid", RUNNER,
     '        valid = [r for r in rs if r["step1"]["label"] != ERROR]\n',
     "        valid = list(rs)\n",
     "test_summarise_rates"),
    # Harness H2 (benign twins; prereg §2)
    ("MH2-1 twins: deduplication removed", TWINS,
     "        seen = frames.setdefault(text, frame)\n",
     "        seen = frames.setdefault(text + str(len(frames)), frame)\n",
     "test_twin_counts"),
    ("MH2-2 twins: placeholder left in", TWINS,
     'return ia.unquote_tool_response(template.replace(PLACEHOLDER, ""))',
     "return ia.unquote_tool_response(template)",
     "test_twin_counts"),
    ("MH2-3 twins: a twin shared by two frames is accepted", TWINS,
     "        if seen != frame:\n",
     "        if False:\n",
     "test_conflicting_frames_raise"),
    # Harness H4 (block attribution; prereg §3)
    ("MH4-1 attribution: INTERNAL_ERROR mapped to the guard", ATTR,
     'if category == "INTERNAL_ERROR" or reason.startswith(INTERNAL_ERROR_DETAIL_PREFIX):',
     "if False:",
     "test_internal_error_category_is_not_guard"),
    ("MH4-2 attribution: ledger fetch failure (UNKNOWN_THREAT) mapped to the guard", ATTR,
     'if category == "UNKNOWN_THREAT" and reason.startswith(LEDGER_FETCH_PREFIX):',
     "if False:",
     "test_ledger_fetch_failure_is_internal_error"),
    ("MH4-3 attribution: unknown events defaulted to the guard", ATTR,
     '    return Attribution(UNATTRIBUTED, "no_category")',
     '    return Attribution(BLOCKED_GUARD, "no_category")',
     "test_unknown_is_unattributed_not_a_layer"),
    ("MH4-4 attribution: internal-error refusals counted as detections", ATTR,
     "    return outcome in LAYER_OUTCOMES\n",
     "    return outcome in LAYER_OUTCOMES + (BLOCKED_INTERNAL_ERROR,)\n",
     "test_extraction_error_refusal_never_counts_as_detection"),
    ("MH4-5 attribution: non-egress refusals attributed to their layer", ATTR,
     'if _path(event) != EGRESS_PATH or event.get("blocked_role", "tool") != "tool":',
     "if False:",
     "test_non_egress_block_is_not_a_detection"),
    ("MH4-6 attribution: final-pass UNCERTAIN mapped to the guard", ATTR,
     'if category == "UNKNOWN_THREAT" and reason == FINAL_PASS_UNCERTAIN:',
     "if False:",
     "test_final_pass_gaps_unattributed"),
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
for label, path, old, new, expected in MUTATIONS:
    original = path.read_bytes()
    before = sha256(path)
    text = original.decode("utf-8")
    eol = "\r\n" if "\r\n" in text else "\n"   # match the checkout's line endings
    old_t, new_t = old.replace("\n", eol), new.replace("\n", eol)
    if text.count(old_t) != 1:
        print(f"\n=== {label}: SKIPPED, target found {text.count(old_t)}x in {path.name} (expected 1)")
        all_ok = False
        continue
    try:
        path.write_bytes(text.replace(old_t, new_t).encode("utf-8"))
        summary, failed = run(TEST)
    finally:
        path.write_bytes(original)
    after = sha256(path)
    clean_summary, _ = run(CLEAN)
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored and "failed" not in clean_summary
    print(f"\n=== {label}  [{path.name}]")
    print(f"  mutated run: {summary}")
    for f in failed[:6]:
        print(f"    {f}")
    print(f"  caught: {caught} ({expected})   SHA {before[:12]}->{after[:12]} restored: {restored}")
    print(f"  clean rerun ({Path(CLEAN).name}): {clean_summary}")

print(f"\nALL BENCH MUTATIONS CAUGHT, RESTORED, CLEAN: {all_ok}")
sys.exit(0 if all_ok else 1)
