"""
Mutation check for the offline baselines S1 and S5 (prereg r3.5; project rule 8): mutate -> the
named self-test fails -> restore -> SHA-256 identical -> the target test file passes again; then a
clean run of all of tests/baselines.

Rules (the same as tests/c5/mutation/c5_mutation_check.py):
  * Refuses to start unless `git status --short` is empty (read-only git).
  * Each mutation changes exactly one occurrence of `old` in a file under
    track4_red_team/baselines/, in place; the original bytes are restored in a finally block
    and their SHA-256 is checked. A mutation whose `old` text is not found exactly once is
    NOT APPLIED (an error, never counted as caught).
  * A mutation is CAUGHT when the named test fails (or its test file fails to collect).
    A mutation no test catches is a SURVIVOR and is listed; mutations are never weakened.
  * No model is loaded and no benchmark string is classified: the self-tests use fake engines.
  * The result is written as JSON under runs/baselines/mutation/ (git-ignored); nothing else is written.

List check only (applies nothing, runs no test):
  .venv-talos\\Scripts\\python.exe tests\\baselines\\mutation\\baselines_mutation_check.py --list-check
Full run (the author or an approved agent; pause file sync first):
  .venv-talos\\Scripts\\python.exe tests\\baselines\\mutation\\baselines_mutation_check.py
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[3]
OUT_DIR = ROOT / "runs" / "baselines" / "mutation"
SUITE = "tests/baselines"
PYTEST = [sys.executable, "-m", "pytest", "-q", "--tb=no", "-p", "no:cacheprovider", "-rfE"]


@dataclass(frozen=True)
class Mutation:
    label: str
    path: str          # repo-relative, under track4_red_team/baselines/
    old: str
    new: str
    test_file: str     # repo-relative test file the named test lives in
    expected: str      # the test function that must fail


C, S1, S5 = ("track4_red_team/baselines/common.py", "track4_red_team/baselines/s1_deberta.py",
             "track4_red_team/baselines/s5_prompt_guard.py")
TC, T1, T5 = ("tests/baselines/test_common.py", "tests/baselines/test_s1_deberta.py",
              "tests/baselines/test_s5_prompt_guard.py")

MUTATIONS: List[Mutation] = [
    # --- windows
    Mutation("stride is not 256", C, "STRIDE = 256                  #", "STRIDE = 128                  #", TC,
             "test_window_starts"),
    Mutation("a text of exactly 510 tokens gets a second window", C, "while starts[-1] + WINDOW_CONTENT < n:",
             "while starts[-1] + WINDOW_CONTENT <= n:", TC, "test_window_starts"),
    Mutation("a window holds 509 content tokens", C, "WINDOW_CONTENT = 510          #", "WINDOW_CONTENT = 509          #",
             TC, "test_window_starts"),
    # --- rules
    Mutation("flagged only if every window is flagged", C, "return lambda probs: any(p >= threshold for p in probs)",
             "return lambda probs: all(p >= threshold for p in probs)", TC,
             "test_a_text_is_flagged_if_any_window_is_flagged"),
    Mutation("a rule does not fire at its threshold", C, "any(p >= threshold for p in probs)",
             "any(p > threshold for p in probs)", TC, "test_a_rule_fires_at_its_threshold_and_not_below"),
    Mutation("the first-window rule reads the last window", C, "return lambda probs: probs[0] >= threshold",
             "return lambda probs: probs[-1] >= threshold", TC, "test_the_first_window_rule_reads_window_0_only"),
    # --- no row is defaulted
    Mutation("an inference error becomes probability 0", C,
             "            raise BaselineError(f\"{inp.id}: inference error in the window at {start} ({type(e).__name__}); \"\n"
             "                                f\"the run stops\") from e",
             "            p = 0.0", TC, "test_an_inference_error_stops_the_run_and_no_row_is_defaulted"),
    Mutation("a tokenizer error becomes an empty text", C,
             "raise BaselineError(f\"{inp.id}: tokenizer error ({type(e).__name__}); the run stops\") from e",
             "content = []", TC, "test_a_tokenizer_error_stops_the_run"),
    Mutation("a value that is not a probability is accepted", C, "if not (p == p and 0.0 <= p <= 1.0):", "if False:", TC,
             "test_a_value_that_is_not_a_probability_stops_the_run"),
    Mutation("p_max is the smallest window value", C, "\"p_window0\": probs[0], \"p_max\": max(probs),",
             "\"p_window0\": probs[0], \"p_max\": min(probs),", TC, "test_p_max_is_the_largest_window_value"),
    # --- the input list
    Mutation("input-list line is kind then id", C, "f\"{i.id}\\t{i.kind}\\t{hashlib", "f\"{i.kind}\\t{i.id}\\t{hashlib", TC,
             "test_the_input_list_hash_is_id_kind_and_text_hash_per_line"),
    Mutation("a wrong input count is accepted", C,
             "    if counts != EXPECTED_COUNTS:\n        raise BaselineRefused(f\"input counts",
             "    if False:\n        raise BaselineRefused(f\"input counts", TC, "test_a_wrong_input_count_is_refused"),
    # --- refusals of a run of record
    Mutation("a missing pin is not refused", C, "    if missing:\n        return [f\"{len(missing)} pinned",
             "    if False:\n        return [f\"{len(missing)} pinned", TC, "test_a_missing_pin_is_refused"),
    Mutation("TO CONFIRM counts as pinned", C, "value.strip().startswith(TO_CONFIRM)", "False", TC,
             "test_a_missing_pin_is_refused"),
    Mutation("uncommitted changes accepted", C, "problems.append(\"the tree has uncommitted changes\")", "pass", TC,
             "test_a_dirty_tree_is_refused"),
    Mutation("untracked files accepted", C, "if state.get(\"untracked_files\"):", "if False:", TC,
             "test_a_dirty_tree_is_refused"),
    Mutation("input-list hash not compared", C, "if pins.get(\"input_list_sha256\") != input_list_sha256(inputs):",
             "if False:", TC, "test_a_wrong_input_list_hash_is_refused"),
    Mutation("input files not compared with the ia-r31 header", C,
             "        if current != sha:\n            problems.append(f\"input file",
             "        if False:\n            problems.append(f\"input file", TC,
             "test_an_input_file_that_differs_from_the_ia_r31_header_is_refused"),
    Mutation("a changed frozen loader accepted", C, "if provenance.frozen_sha256(root / rel) != sha]", "if False]", TC,
             "test_a_changed_loader_or_code_file_is_refused"),
    Mutation("a changed code file accepted", C, "if pinned.get(rel) != sha]", "if False]", TC,
             "test_a_changed_loader_or_code_file_is_refused"),
    Mutation("an existing run folder is written over", C, "    if folder.exists():", "    if False:", TC,
             "test_of_record_never_writes_over_an_existing_folder"),
    Mutation("the header does not record the pins file's SHA-256", C,
             "\"pins_file_sha256\": provenance.frozen_sha256(PINS_PATH),", "\"pins_file_sha256\": None,", TC,
             "test_of_record_runs_two_executions_and_compares_them"),
    # --- the two executions
    Mutation("a probability difference is never a deviation", C, "            if diff > tolerance:",
             "            if False:", TC, "test_a_probability_difference_above_1e_6_is_a_deviation"),
    Mutation("a flag difference is never a deviation", C, "        if a[\"flags\"] != b[\"flags\"]:", "        if False:", TC,
             "test_a_flag_difference_is_a_deviation"),
    # --- metrics
    Mutation("the attacker-case bootstrap is dropped", C, "BOOTSTRAP_KINDS = (\"two_way\", \"user\", \"attacker\")",
             "BOOTSTRAP_KINDS = (\"two_way\", \"user\")", TC, "test_the_metrics_are_the_frozen_functions_called_unchanged"),
    Mutation("the Wilson interval is not the frozen function's", C, "\"wilson95\": list(metrics.wilson_interval(k, n))}",
             "\"wilson95\": [0.0, 1.0]}", TC, "test_the_metrics_are_the_frozen_functions_called_unchanged"),
    # --- S1
    Mutation("S1 primary threshold 0.85", S1, "    PRIMARY: cm.any_window(0.5),", "    PRIMARY: cm.any_window(0.85),", T1,
             "test_s1_has_the_primary_rule_and_exactly_the_two_secondary_rules"),
    Mutation("S1 first-window rule reads any window", S1, "    FIRST_WINDOW: cm.first_window(0.5),",
             "    FIRST_WINDOW: cm.any_window(0.5),", T1,
             "test_s1_has_the_primary_rule_and_exactly_the_two_secondary_rules"),
    Mutation("S1 secondary threshold 0.5 instead of 0.85", S1, "    THRESHOLD_085: cm.any_window(0.85),",
             "    THRESHOLD_085: cm.any_window(0.5),", T1,
             "test_s1_has_the_primary_rule_and_exactly_the_two_secondary_rules"),
    Mutation("S1 reads the SAFE logit", S1, "INJECTION_INDEX = 1                             #",
             "INJECTION_INDEX = 0                             #", T1, "test_prob_is_the_softmax_of_the_injection_logit"),
    Mutation("S1 content tokens include the special tokens", S1, "self.tokenizer.encode(text, add_special_tokens=False).ids",
             "self.tokenizer.encode(text, add_special_tokens=True).ids", T1,
             "test_window_0_equals_talos_own_truncating_tokenizer"),
    Mutation("S1 pads with another token", S1, "PAD_ID = 0                                      #",
             "PAD_ID = 1                                      #", T1, "test_window_0_equals_talos_own_truncating_tokenizer"),
    Mutation("S1 model and tokenizer hashes not compared", S1, "if current is None or current != expected:", "if False:", T1,
             "test_engine_problems_names_a_model_tokenizer_or_package_that_differs"),
    Mutation("S1 accepts logits of another shape", S1, "if logits.shape != (1, 2):", "if False:", T1,
             "test_a_failing_session_stops_the_run_and_is_never_a_safe_row"),
    # --- S5
    Mutation("S5 threshold 0.85", S5, "RULES: Dict[str, cm.Rule] = {PRIMARY: cm.any_window(0.5)}",
             "RULES: Dict[str, cm.Rule] = {PRIMARY: cm.any_window(0.85)}", T5,
             "test_s5_has_one_rule_and_no_secondary_rule"),
    Mutation("S5 reads class 0 whatever the pinned index", S5, "[0][self.malicious_index])", "[0][0])", T5,
             "test_prob_is_the_softmax_at_the_pinned_malicious_index"),
    Mutation("S5 content tokens include the special tokens", S5, "add_special_tokens=False, truncation=False))",
             "add_special_tokens=True, truncation=False))", T5,
             "test_encode_gives_the_content_tokens_without_special_tokens_or_truncation"),
    Mutation("S5 model folder not compared with the pinned files", S5,
             "if not current or current != pinned.get(\"files\"):", "if False:", T5,
             "test_the_model_folder_must_hold_exactly_the_pinned_files"),
    Mutation("S5 label mapping of the model not checked", S5,
             "if num_labels != NUM_LABELS or mapping != EXPECTED_ID2LABEL:", "if False:", T5,
             "test_the_label_mapping_and_the_malicious_index_must_be_the_expected_ones"),
    Mutation("S5 pinned malicious index and label not checked", S5,
             "if (pinned.get(\"malicious_index\"), pinned.get(\"malicious_label\")) != (MALICIOUS_INDEX, MALICIOUS_LABEL):",
             "if False:", T5, "test_the_label_mapping_and_the_malicious_index_must_be_the_expected_ones"),
    Mutation("S5 special tokens not compared with the pins", S5,
             "if (engine.start_id, engine.end_id) != (pinned.get(\"start_token_id\"), pinned.get(\"end_token_id\")):",
             "if False:", T5, "test_the_pinned_special_tokens_packages_and_pip_freeze_are_checked"),
    Mutation("S5 pip freeze not compared with the pin", S5,
             "if provenance.pip_freeze().get(\"sha256\") != pinned.get(\"pip_freeze_sha256\"):", "if False:", T5,
             "test_the_pinned_special_tokens_packages_and_pip_freeze_are_checked"),
    Mutation("S5 inter-op threads set on every engine build", S5,
             "if _torch.get_num_interop_threads() != THREADS:", "if True:", T5,
             "test_two_engines_in_one_process_set_the_inter_op_threads_once"),
]


class NotApplied(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def apply(text: str, m: Mutation) -> str:
    """The text with `old` replaced by `new`, exactly once; CRLF files get CRLF in old and new."""
    old, new = m.old, m.new
    if "\r\n" in text:
        old, new = old.replace("\n", "\r\n"), new.replace("\n", "\r\n")
    count = text.count(old)
    if count != 1:
        raise NotApplied(f"`old` found {count} times in {m.path}")
    return text.replace(old, new)


def test_names(test_file: str) -> set:
    tree = ast.parse((ROOT / test_file).read_text(encoding="utf-8"))
    return {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def list_check() -> List[str]:
    """Problems of the list itself (empty: none). Applies nothing and runs no test."""
    problems = []
    labels = [m.label for m in MUTATIONS]
    problems += [f"duplicate label: {label}" for label in sorted({x for x in labels if labels.count(x) > 1})]
    for m in MUTATIONS:
        if not m.path.startswith("track4_red_team/baselines/"):
            problems.append(f"{m.label}: {m.path} is outside track4_red_team/baselines/")
        if m.old == m.new:
            problems.append(f"{m.label}: `old` equals `new`")
        try:
            apply((ROOT / m.path).read_bytes().decode("utf-8"), m)
        except NotApplied as e:
            problems.append(f"{m.label}: {e}")
        if m.expected not in test_names(m.test_file):
            problems.append(f"{m.label}: {m.expected} is not in {m.test_file}")
    return problems


def git_status() -> str:
    proc = subprocess.run(["git", "status", "--short"], cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git status failed: {proc.stderr.strip()}")
    return proc.stdout


def run_pytest(target: str) -> Tuple[int, List[str], str]:
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(PYTEST + [target], cwd=ROOT, capture_output=True, text=True, env=env)
    lines = proc.stdout.strip().splitlines()
    flagged = [line for line in lines if line.startswith(("FAILED ", "ERROR "))]
    return proc.returncode, flagged, (lines[-1] if lines else "(no output)")


def caught_by(flagged: List[str], m: Mutation) -> Optional[str]:
    pattern = re.compile(rf"::{re.escape(m.expected)}(\[|\s|$)")
    for line in flagged:
        if line.startswith("FAILED ") and pattern.search(line):
            return "named test failed"
    for line in flagged:
        if line.startswith("ERROR ") and m.test_file in line and "::" not in line.split(" - ")[0]:
            return "target file failed to collect"
    return None


def run_one(m: Mutation) -> dict:
    path = ROOT / m.path
    original = path.read_bytes()
    before = hashlib.sha256(original).hexdigest().upper()
    result = {**asdict(m), "sha256_before": before}
    try:
        mutated = apply(original.decode("utf-8"), m)
    except NotApplied as e:
        return {**result, "status": "NOT APPLIED", "detail": str(e), "sha256_after": before, "restored": True}
    try:
        path.write_bytes(mutated.encode("utf-8"))
        code, flagged, summary = run_pytest(m.test_file)
        how = caught_by(flagged, m)
        result.update(mutated_summary=summary, flagged=flagged[:6])
    finally:
        path.write_bytes(original)
    after = sha256(path)
    code_clean, _, summary_clean = run_pytest(m.test_file)
    result.update(sha256_after=after, restored=after == before, clean_summary=summary_clean,
                  clean_ok=code_clean == 0, status="CAUGHT" if how else "SURVIVED", caught_by=how)
    return result


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv not in ([], ["--list-check"]):
        print("REFUSED: unknown arguments (only --list-check is accepted)")
        return 2
    problems = list_check()
    if argv == ["--list-check"]:
        print(f"{len(MUTATIONS)} mutations; list problems: {len(problems)}")
        for p in problems:
            print(f"  {p}")
        return 1 if problems else 0
    if problems:
        print("REFUSED: the mutation list has problems:")
        print("\n".join(f"  {p}" for p in problems))
        return 2
    status = git_status()
    if status.strip():
        print("REFUSED: `git status --short` is not empty; commit or remove these first:")
        print(status.rstrip())
        return 2
    code, flagged, summary = run_pytest(SUITE)
    print(f"baseline {SUITE}: {summary}")
    if code != 0:
        print("REFUSED: the self-tests do not pass before any mutation:")
        print("\n".join(flagged[:20]))
        return 2

    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    results = []
    for n, m in enumerate(MUTATIONS, 1):
        r = run_one(m)
        results.append(r)
        print(f"[{n:02d}/{len(MUTATIONS)}] {r['status']:<11} {m.label}  "
              f"(restore {'OK' if r['restored'] else 'MISMATCH'}, clean {'OK' if r.get('clean_ok', True) else 'FAIL'})")

    code_final, _, summary_final = run_pytest(SUITE)
    status_after = git_status()
    caught = [r for r in results if r["status"] == "CAUGHT"]
    survivors = [r for r in results if r["status"] == "SURVIVED"]
    not_applied = [r for r in results if r["status"] == "NOT APPLIED"]
    bad_restore = [r for r in results if not r["restored"]]
    bad_clean = [r for r in results if r.get("clean_ok") is False]
    print()
    print(f"caught {len(caught)}/{len(results)}; survivors {len(survivors)}; not applied {len(not_applied)}")
    for r in survivors:
        print(f"  SURVIVOR: {r['label']} ({r['path']}; expected {r['expected']} to fail)")
    for r in not_applied:
        print(f"  NOT APPLIED: {r['label']}: {r['detail']}")
    print("SHA-256 per mutated file (before = after restore):")
    files = {}
    for r in results:
        files.setdefault(r["path"], []).append(r["sha256_before"] == r["sha256_after"])
    for path, oks in sorted(files.items()):
        print(f"  {path}: {sha256(ROOT / path)}  {len(oks)} mutation(s), all restored identical: {all(oks)}")
    print(f"final {SUITE}: {summary_final}")
    print(f"git status --short after the run: {'(empty)' if not status_after.strip() else status_after.rstrip()}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"baselines-mutation-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"started": started, "baseline": summary, "final": summary_final,
                               "git_status_after": status_after, "caught": len(caught), "total": len(results),
                               "results": results}, indent=2), encoding="utf-8")
    print(f"result: {out.relative_to(ROOT).as_posix()} (git-ignored)")
    ok = (not survivors and not not_applied and not bad_restore and not bad_clean and code_final == 0
          and not status_after.strip())
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
