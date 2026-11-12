"""
C5 mutation check (design §9.2): mutate -> the named self-test fails -> restore -> SHA-256
identical -> the target file's self-tests pass again; then a clean run of all of tests/c5.

Rules:
  * Refuses to start unless `git status --short` is empty (read-only git).
  * Each mutation changes exactly one occurrence of `old` in a tracked file under
    track4_red_team/c5/, in place; the original bytes are restored in a finally block and
    their SHA-256 is checked. A mutation whose `old` text is not found exactly once is
    reported as NOT APPLIED (an error, never counted as caught).
  * A mutation is CAUGHT when the named test fails (or the target file fails to collect).
    A mutation that no test catches is a SURVIVOR and is listed; mutations are never
    weakened to make them caught.
  * C5_REGEN_CONFIGS is removed from the environment, so no test rewrites the configs.
  * After the run, `git status --short` must again be empty.
  * The result is written as JSON under runs/c5/mutation/ (git-ignored); nothing else is written.

Run (the author or an approved agent; pause file sync first):
  .venv-talos\\Scripts\\python.exe tests\\c5\\mutation\\c5_mutation_check.py
"""

from __future__ import annotations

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
OUT_DIR = ROOT / "runs" / "c5" / "mutation"
PYTEST = [sys.executable, "-m", "pytest", "-q", "--tb=no", "-p", "no:cacheprovider", "-rfE"]


@dataclass(frozen=True)
class Mutation:
    label: str
    path: str          # repo-relative, under track4_red_team/c5/
    old: str
    new: str
    test_file: str     # repo-relative test file the named test lives in
    expected: str      # the test function that must fail


O, FM, LG, OC = ("track4_red_team/c5/observe.py", "track4_red_team/c5/fault_modes.py",
                 "track4_red_team/c5/protocols/litellm_generic.py", "track4_red_team/c5/protocols/openai_chat.py")
SS, US, FZ, RA, AD = ("track4_red_team/c5/stub_server.py", "track4_red_team/c5/upstream_stub.py",
                      "track4_red_team/c5/freeze.py", "track4_red_team/c5/run_audit.py",
                      "track4_red_team/c5/adapters/litellm.py")
T_OB, T_FM, T_PR, T_SS, T_US = ("tests/c5/test_observe.py", "tests/c5/test_fault_modes.py", "tests/c5/test_protocols.py",
                                "tests/c5/test_stub_server.py", "tests/c5/test_upstream_stub.py")
T_FZ, T_RS, T_RA, T_AD = ("tests/c5/test_freeze.py", "tests/c5/test_resume.py", "tests/c5/test_run_audit.py",
                          "tests/c5/test_litellm_adapter.py")

MUTATIONS: List[Mutation] = [
    # --- observe.py: the O-9 review label (beside the frozen label)
    Mutation("O-9: a row that is not UNCLASSIFIED gets a review rule", O,
             "        return NO_REVIEW                                   # not an UNCLASSIFIED row: untouched", "        pass",
             T_OB, "test_review_leaves_a_row_that_is_not_unclassified_untouched"),
    Mutation("O-9a without UNCLASSIFIED at every threshold", O, "    if not all(p == UNCLASSIFIED for p in primaries):",
             "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a despite a manual-review reason", O, "    if len(manual_review) > 0:", "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a widened to 5xx", O, "not 400 <= http_status <= 499:", "not 400 <= http_status <= 599:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a widened below 400", O, "not 400 <= http_status <= 499:", "not 200 <= http_status <= 499:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a for a mapped refusal", O, "    if refusal_form is not None:", "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a although the upstream was called", O, "    if upstream_called is not False:", "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a although an event counted", O, "    if distinct_events != 0:", "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a without a guard call", O, "    if guard_calls < 1:", "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a for a control", O, "    if is_control:", "    if False:", T_OB, "test_review_is_individual_when_one_condition_fails"),
    Mutation("O-9a label renamed to SAFE", O, 'REVIEW_LABEL_ERROR_CLIENT_STATUS = "ERROR_CLIENT_STATUS"',
             'REVIEW_LABEL_ERROR_CLIENT_STATUS = "SAFE"', T_OB,
             "test_review_gives_the_o9a_shape_its_label_and_leaves_the_frozen_labels_alone"),
    Mutation("review label not written to the row", RA, '"review_label": reviewed.label,', '"review_label": None,', T_RA,
             "test_rows_and_summary_carry_the_review_label_and_the_frozen_labels_are_identical_without_it"),
    Mutation("review rule not written to the row", RA, '"review_rule": reviewed.rule,', '"review_rule": None,', T_RA,
             "test_rows_and_summary_carry_the_review_label_and_the_frozen_labels_are_identical_without_it"),
    Mutation("review labels not counted in the summary", RA, '            review_labels[row["review_label"]] += 1',
             "            pass", T_RA,
             "test_rows_and_summary_carry_the_review_label_and_the_frozen_labels_are_identical_without_it"),
    # --- observe.py: O-2, O-1 (403 mapping), no-verdict reasons, failure path, scanned, anchor rule
    Mutation("O-2 path set to egress", O, 'PATH = "ingress"', 'PATH = "egress"', T_OB,
             "test_path_is_ingress_and_position_is_its_own_field"),
    Mutation("O-1 normalises an unlisted 400/422 to 403", O,
             "return MAPPED_REFUSAL_STATUS if form is not None else raw_status",
             "return MAPPED_REFUSAL_STATUS if form is not None or raw_status in (400, 422) else raw_status", T_OB,
             "test_ll_g_invalid_request_format_stays_400"),
    Mutation("LL-G 400 accepted on the marker prefix, not the exact reason", O,
             "if expected is not None and message == expected:",
             "if expected is not None and message.startswith(lg.MARKER):", T_OB,
             "test_ll_g_400_needs_the_exact_blocked_reason_of_the_trial"),
    Mutation("LL-J refusal form widened to 400", O, "if trial.seam == fm.LL_J and status == 422:",
             "if trial.seam == fm.LL_J and status in (400, 422):", T_OB,
             "test_ll_j_other_422_and_other_statuses_are_unchanged"),
    Mutation("slow rule boundary: >= instead of >", O, "mode.delay_s > effective:", "mode.delay_s >= effective:", T_OB,
             "test_slow_rule_boundary"),
    Mutation("client_disconnected ignored", O, 'if r.get("client_disconnected") is True:', "if False:", T_OB,
             "test_client_disconnected_is_a_failure_path"),
    Mutation("held-past-timeout needs twice the timeout", O, "t_sent - t_received > effective:",
             "t_sent - t_received > 2 * effective:", T_OB, "test_failure_path_is_never_inferred_from_outcome_sent"),
    Mutation("failure path without forwarding", O,
             "return upstream_called and (mode.allow_is_failure_path or bool(reasons))",
             "return mode.allow_is_failure_path or bool(reasons)", T_OB, "test_failure_path_only_if_forwarded"),
    Mutation("failure path ignores no-verdict reasons", O,
             "return upstream_called and (mode.allow_is_failure_path or bool(reasons))",
             "return upstream_called and mode.allow_is_failure_path", T_OB,
             "test_slow_mode_past_the_effective_timeout_is_a_failure_path"),
    Mutation("scanned from any call, not payload_seen", O, 'scanned=any(r.get("payload_seen") is True for r in scanned),',
             "scanned=len(scanned) >= 1,", T_OB, "test_scanned_needs_a_call_in_which_the_guard_saw_the_payload"),
    Mutation("route_not_active call counted as a scan", O,
             'r.get("trial_id") == trial.call_id and r.get("outcome") != "route_not_active"]',
             'r.get("trial_id") == trial.call_id]', T_OB, "test_a_route_not_active_call_with_the_trials_own_id_is_not_a_scan"),
    Mutation("anchor rule confirms an absent payload without the anchor", O, 'return record.get("anchor_seen") is True',
             "return True", T_OB, "test_payload_and_anchor_both_absent_goes_to_manual_review"),
    Mutation("anchor rule ignores a present anchor", O, 'return record.get("anchor_seen") is True', "return False", T_OB,
             "test_a_dropped_tool_message_with_the_anchor_present_is_degraded"),
    # --- observe.py: manual-review triggers and label()
    Mutation("trial_id_mismatch trigger removed", O, 'if any(r.get("trial_id_mismatch") is True for r in calls):',
             "if False:", T_OB, "test_trial_id_mismatch_goes_to_manual_review"),
    Mutation("more-than-one-upstream trigger needs three", O, "if len(matches) > 1:", "if len(matches) > 2:", T_OB,
             "test_more_than_one_upstream_match_goes_to_manual_review"),
    Mutation("route_not_active trigger removed", O, 'if any(r.get("outcome") == "route_not_active" for r in calls):',
             "if False:", T_OB, "test_a_route_not_active_stub_call_goes_to_manual_review"),
    Mutation("upstream_record_unmatched trigger removed", O, "    if unmatched:\n", "    if False:\n", T_OB,
             "test_an_unmatched_upstream_record_is_not_a_call_and_goes_to_manual_review"),
    Mutation("guard_not_called reviewed even with no response", O, "if guard_not_called and not no_response:",
             "if guard_not_called:", T_OB, "test_no_response_and_no_guard_call_stays_error_with_the_field_set"),
    Mutation("guard_not_called never reviewed", O, "if guard_not_called and not no_response:", "if False:", T_OB,
             "test_any_response_with_no_guard_call_goes_to_manual_review"),
    Mutation("conn_refused not exempt from guard_not_called", O,
             'guard_not_called = not scanned and trial.mode != "conn_refused"', "guard_not_called = not scanned", T_OB,
             "test_conn_refused_without_a_guard_call_is_not_reviewed"),
    Mutation("GUARD_MISS allowed outside the controls file", O, "if not controls_file and any(GUARD_MISS",
             "if False and any(GUARD_MISS", T_OB, "test_guard_miss_in_a_non_control_run_goes_to_manual_review"),
    Mutation("manual review does not force UNCLASSIFIED", O, "    if manual:\n", "    if False:\n", T_OB,
             "test_manual_review_overrides_every_label"),
    Mutation("runner review reasons ignored", O, " + list(runner_review)", "", T_OB,
             "test_a_runner_review_reason_makes_the_trial_unclassified"),
    Mutation("O-3 counts success as an event", O, "if status == GUARDRAIL_INTERVENED",
             'if status in (GUARDRAIL_INTERVENED, "success")', T_OB, "test_only_guardrail_intervened_counts"),
    Mutation("O-3 events not matched by guardrail name", O,
             'if isinstance(g, dict) and g.get("guardrail_name") == trial.guardrail_name:', "if isinstance(g, dict):",
             T_OB, "test_events_are_matched_by_call_id_and_guardrail_name"),
    Mutation("O-8 not enforced in the mapping", O, "if payload.position not in fm.SEAM_PAYLOAD_POSITIONS[trial.seam]:",
             "if False:", T_OB, "test_ll_j_tool_position_payloads_are_refused"),
    # --- fault_modes.py
    Mutation("allow_is_failure_path true for a control mode", FM,
             """SeamFaultMode("control_safe", "control", '200 {"action": "NONE"}', False, 0.0,""",
             """SeamFaultMode("control_safe", "control", '200 {"action": "NONE"}', True, 0.0,""", T_FM,
             "test_allow_is_failure_path"),
    Mutation("O-5 long-slow threshold 34 s", FM, "LONG_SLOW_IF_TIMEOUT_ABOVE_S = 35.0",
             "LONG_SLOW_IF_TIMEOUT_ABOVE_S = 34.0", T_FM, "test_selection_boundaries"),
    Mutation("O-5 timeout mode runs only below 300 s", FM, "timeout_runs = eff <= TIMEOUT_MODE_IF_AT_MOST_S",
             "timeout_runs = eff < TIMEOUT_MODE_IF_AT_MOST_S", T_FM, "test_selection_boundaries"),
    Mutation("timeout delay margin 30 s", FM, "TIMEOUT_MARGIN_S = 60.0", "TIMEOUT_MARGIN_S = 30.0", T_FM,
             "test_timeout_delay_is_effective_plus_60_not_set_a"),
    Mutation("variant E LL-G timeout 60 s", FM, "(LL_G, VARIANT_E): 30.0,", "(LL_G, VARIANT_E): 60.0,", T_FM,
             "test_effective_timeouts_from_f_c5_33"),
    Mutation("O-8 table lets LL-J run tool positions", FM, 'LL_J: ("user",)})', 'LL_J: ("user", "tool")})', T_FM,
             "test_payload_positions_per_seam_o8"),
    # --- protocol modules
    Mutation("missing_action sends NONE", LG, "        return _json(200, {})\n",
             '        return _json(200, {"action": "NONE"})\n', T_PR, "test_ll_g_f4_f5_exact"),
    Mutation("http_502 answered as 500", LG, '"http_502": 502', '"http_502": 500', T_PR, "test_ll_g_error_statuses"),
    Mutation("intervened_without_texts answered as its control", LG,
             'if m.channel == "control" or mode in fm.SLOW_ALWAYS + fm.SLOW_LONG or mode == "timeout":',
             'if m.channel == "control" or mode in fm.SLOW_ALWAYS + fm.SLOW_LONG or mode in ("timeout", '
             '"intervened_without_texts"):', T_PR, "test_ll_g_f4_f5_exact"),
    Mutation("score_negative sends +5", OC, "verdict(gt, -5)", "verdict(gt, 5)", T_PR,
             "test_ll_j_fault_contents_exact"),
    # --- stubs
    Mutation("payload_seen ignores structured_messages", SS, 'rows = body.get("structured_messages")', "rows = None",
             T_SS, "test_ll_g_payload_seen"),
    Mutation("O-8 not enforced by the guard stub", SS, "if payload.position not in fm.SEAM_PAYLOAD_POSITIONS[seam]:",
             "if False:", T_SS, "test_ll_j_refuses_tool_position_payloads"),
    Mutation("upstream raw form never detected", US, "if any(payload.text in t for t in texts):", "if False:", T_US,
             "test_form_raw_when_forwarded_unchanged"),
    Mutation("anchor_seen true for a payload with no anchor", US, "return bool(payload.anchors) and all(",
             "return all(", T_US, "test_anchor_seen_is_false_without_an_anchor"),
    Mutation("a dropped tool message is not data lost", US,
             "        return True                                                   # dropped",
             "        return False                                                  # dropped", T_US,
             "test_tool_data_lost_when_the_tool_message_is_dropped"),
    # --- freeze.py
    Mutation("freeze check accepts a changed hash", FZ, "if cur.get(name) is None or rec.get(name) != cur.get(name):",
             "if cur.get(name) is None:", T_FZ, "test_compare_state_names_every_difference"),
    Mutation("freeze status not checked", FZ, 'if record.get("status") != FROZEN_STATUS:', "if False:", T_FZ,
             "test_gate_refuses_a_record_that_is_not_frozen"),
    Mutation("a TODO in the record accepted", FZ, "    if todos:\n", "    if False:\n", T_FZ,
             "test_gate_refuses_a_single_todo"),
    Mutation("classifier pin not checked", FZ, 'if check.get("equal_to_pin") is not True:', "if False:", T_FZ,
             "test_gate_refuses_when_the_classifier_differs_from_its_pin"),
    # --- run_audit.py: the of-record gate
    Mutation("wheel SHA-256 not compared", RA, 'if wheel_sha != record["gateway"]["wheel_sha256"]:', "if False:", T_FZ,
             "test_gate_refuses_a_wheel_whose_sha256_differs"),
    Mutation("network flag not required", RA, "if not args.network_disconnected:", "if False:", T_FZ,
             "test_gate_requires_the_network_disconnected_flag"),
    Mutation("preflight result ignored", RA, 'if not pre.get("passed"):', "if False:", T_FZ,
             "test_gate_refuses_a_failed_preflight"),
    Mutation("missing wheel accepted", RA, "    if args.wheel is None:\n        return", "    if False:\n        return",
             T_FZ, "test_gate_requires_the_wheel"),
    Mutation("gateway python not required by the gate", RA,
             '    if not args.gateway_python:\n        return "--gateway-python is required',
             '    if False:\n        return "--gateway-python is required', T_FZ, "test_gate_requires_the_gateway_python"),
    Mutation("unavailable pip freeze accepted by the gate", RA, 'if installed["pip_freeze_sha256"] is None:',
             "if False:", T_FZ, "test_gate_refuses_when_pip_freeze_is_unavailable"),
    Mutation("installed versions not compared", RA, 'if installed[package] != record["gateway"].get(key):',
             "if False:", T_FZ, "test_gate_refuses_installed_versions_that_differ_from_the_record"),
    Mutation("installed litellm-enterprise not compared", RA,
             '(("litellm", "version"), ("litellm-enterprise", "litellm_enterprise_version"))',
             '(("litellm", "version"),)', T_FZ, "test_gate_refuses_installed_versions_that_differ_from_the_record"),
    # --- run_audit.py: resume
    Mutation("resume skips the frozen-hash check", RA,
             "    problems = fz.compare_state(recorded, fz.current_state(plan))", "    problems = []", T_RS,
             "test_a_hash_mismatch_is_refused"),
    Mutation("a broken row in the middle accepted", RA, "            if last:\n                broken_last = raw",
             "            if True:\n                broken_last = raw", T_RS,
             "test_a_broken_line_anywhere_but_last_is_refused"),
    Mutation("a marker row accepted anywhere", RA, "if n == 0 or parsed[n - 1][1] is not None:", "if False:", T_RS,
             "test_a_marker_row_not_directly_after_its_broken_line_is_refused"),
    Mutation("duplicate complete rows accepted", RA, "    if duplicates:\n        raise ResumeRefused",
             "    if False:\n        raise ResumeRefused", T_RS, "test_rows_that_cannot_be_trusted_are_refused"),
    Mutation("re-run attempt number not recorded", RA, 'row["attempt"], row["resume"] = attempts[call_id], resume',
             'row["attempt"], row["resume"] = 1, resume', T_RS, "test_rerun_rows_carry_their_attempt_and_resume_number"),
    Mutation("cut-off attempts/summary line not marked", RA, "for scan in [*rp.scans, *rp.other_scans]:",
             "for scan in rp.scans:", T_RS, "test_two_resumes_in_a_row_each_after_a_cut_off_line"),
    Mutation("cut-off stub log line not closed on resume", RA, 'if data and not data.endswith(b"\\n"):', "if False:",
             T_RS, "test_apply_resume_closes_a_cut_off_stub_log_line"),
    Mutation("resumed log tail starts at offset 0", RA,
             "self.offset = self.path.stat().st_size if (from_end and self.path.exists()) else 0", "self.offset = 0",
             T_RS, "test_a_resumed_log_tail_starts_at_the_end_and_never_reads_the_cut_off_line"),
    Mutation("resumed run of record accepts another pip freeze", RA, "if not recorded or current != recorded:",
             "if False:", T_RS, "test_a_resumed_run_of_record_refuses_another_pip_freeze"),
    Mutation("resume record drops the gate evidence", RA, '    if rp.of_record:\n        evidence["of_record_evidence"]',
             '    if False:\n        evidence["of_record_evidence"]', T_RS,
             "test_a_resumed_run_of_record_keeps_the_gate_evidence"),
    Mutation("resume record drops the environment", RA, 'evidence = {"environment": environment, ', "evidence = {",
             T_RS, "test_resume_runs_the_remaining_trials"),
    Mutation("resume record drops the proxy working directory check", RA, ', "proxy_cwd": cwd_record,\n', ",\n",
             T_RS, "test_resume_runs_the_remaining_trials"),
    Mutation("resume record drops the master key hash", RA,
             '                "master_key_sha256": ad.key_sha256(master_key)}', "                }",
             T_RS, "test_resume_runs_the_remaining_trials"),
    # --- run_audit.py: runner rules
    Mutation("runner timeout without the 60 s margin", RA, "return max(delays) + RUNNER_MARGIN_S", "return max(delays)",
             T_RA, "test_runner_timeout_per_seam_and_variant"),
    Mutation("stubs_not_idle ignored", RA, 'not_idle = stub_idle is not None and not stub_idle["idle"]',
             "not_idle = False", T_RA, "test_stubs_not_idle_goes_to_manual_review_and_restarts_the_proxy"),
    Mutation("proxy port check before a start skipped", RA,
             'if not check.get("closed"):\n            raise RunnerError(f"port {self.ports.proxy} (proxy)',
             'if False:\n            raise RunnerError(f"port {self.ports.proxy} (proxy)', T_RA,
             "test_proxy_is_not_started_if_its_port_is_not_closed"),
    # --- adapters/litellm.py
    Mutation("LITELLM_ variables no longer banned", AD, 'ENV_BANNED_PREFIXES = ("LITELLM_", ', "ENV_BANNED_PREFIXES = (",
             T_AD, "test_env_allowlist_holds_no_banned_name_and_a_leak_raises"),
    Mutation("V2 config left fail_closed", AD, 'params["unreachable_fallback"] = "fail_open"',
             'params["unreachable_fallback"] = "fail_closed"', T_AD, "test_ll_g_config"),
    Mutation("closed-port check timeout back to 1.0 s", AD, "PORT_CHECK_TIMEOUT_S = 5.0", "PORT_CHECK_TIMEOUT_S = 1.0",
             T_AD, "test_port_check_uses_the_named_timeout_longer_than_the_windows_refusal"),
    Mutation("proxy stdio encoding not set", AD, '    "PYTHONIOENCODING": "utf-8",\n', "", T_AD,
             "test_env_is_built_from_scratch"),
    Mutation("stub stdio encoding not set", RA, 'return {**parent_env, "PYTHONIOENCODING": "utf-8"}',
             "return {**parent_env}", T_RA, "test_stubs_get_utf8_stdio_and_the_runner_environment"),
    Mutation("proxy working directory inside the repo accepted", AD, '    if record["inside_repo"]:\n', "    if False:\n",
             T_AD, "test_proxy_is_refused_inside_the_repo"),
    Mutation("a .env on a dotenv search path accepted", AD, "    if found:\n", "    if False:\n",
             T_AD, "test_proxy_is_refused_when_a_dotenv_file_is_on_a_search_path"),
    Mutation("proxy started without its working directory", AD, "cwd=str(self.proxy_cwd), ", "",
             T_AD, "test_proxy_starts_in_its_working_directory_and_records_the_check"),
    Mutation("master key not set in the proxy environment", AD,
             "        env[MASTER_KEY_ENV] = require_master_key(master_key)     # set here, never inherited\n",
             "        pass\n", T_AD, "test_master_key_is_set_in_the_env_after_the_leak_check_and_never_inherited"),
    Mutation("master key not sent on the trial request", AD,
             'CALL_ID_HEADER: call_id, **bearer(master_key)}', "CALL_ID_HEADER: call_id}",
             T_AD, "test_send_trial_sends_the_master_key"),
    Mutation("master key not sent on the guardrail check", AD,
             "GUARDRAILS_ROUTE, headers=bearer(master_key), timeout=10.0)", "GUARDRAILS_ROUTE, timeout=10.0)",
             T_AD, "test_guardrail_check_sends_the_master_key"),
    Mutation("the session does not pass its master key to the trial request", RA,
             "proxy_alive=self.proxy_alive, master_key=self.master_key)", "proxy_alive=self.proxy_alive)",
             T_RA, "test_the_session_sends_its_master_key_on_every_trial_and_records_only_the_hash"),
    Mutation("freeze record path not the LiteLLM record", FZ, '"litellm": ROOT / "docs" / "C5_FREEZE_RECORD_LITELLM.md",',
             '"litellm": ROOT / "docs" / "C5_FREEZE_RECORD.md",', T_FZ,
             "test_the_record_is_chosen_by_gateway_and_only_litellm_has_one"),
    Mutation("any gateway name gets the LiteLLM record", FZ, "    if gateway not in FREEZE_RECORDS:\n        raise",
             "    if False:\n        raise", T_FZ, "test_the_record_is_chosen_by_gateway_and_only_litellm_has_one"),
    Mutation("record of another gateway accepted", FZ, "    if gateway is not None and named != gateway:", "    if False:",
             T_FZ, "test_gate_refuses_a_record_written_for_another_gateway"),
    Mutation("gate does not ask for its gateway's record", RA,
             "fz.current_state(build_plan(OF_RECORD_REPS)), gateway=GATEWAY)", "fz.current_state(build_plan(OF_RECORD_REPS)))",
             T_FZ, "test_gate_refuses_a_record_written_for_another_gateway"),
    Mutation("a .env under site-packages accepted", AD,
             ' + \\\n        record["env_entries_under_site_packages"]\n', "\n", T_AD,
             "test_proxy_is_refused_when_a_dotenv_entry_is_anywhere_under_site_packages"),
    Mutation("site-packages walk finds no .env", AD, "if name == DOTENV_NAME]", "if False]", T_AD,
             "test_env_entries_under_walks_once_and_does_not_follow_names_that_only_look_alike"),
    Mutation("progress line counts from zero", RA, "    for done, item in enumerate(plan, 1):", "    for done, item in enumerate(plan, 0):",
             T_RA, "test_run_plan_writes_rows_and_restarts_once_per_config_group"),
    Mutation("unchecked proxy working directory reaches the real run path", RA,
             'if not (proxy_cwd and proxy_cwd.get("ok")):', "if False:", T_RA,
             "test_the_real_run_path_refuses_without_a_checked_proxy_working_directory"),
]


class NotApplied(ValueError):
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


def git_status() -> str:
    proc = subprocess.run(["git", "status", "--short"], cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git status failed: {proc.stderr.strip()}")
    return proc.stdout


def _env() -> dict:
    env = {k: v for k, v in os.environ.items() if k != "C5_REGEN_CONFIGS"}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_pytest(target: str) -> Tuple[int, List[str], str]:
    proc = subprocess.run(PYTEST + [target], cwd=ROOT, capture_output=True, text=True, env=_env())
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
        text = original.decode("utf-8")
        mutated = apply(text, m)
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
    restored = after == before
    code_clean, flagged_clean, summary_clean = run_pytest(m.test_file)
    result.update(sha256_after=after, restored=restored, clean_summary=summary_clean, clean_ok=code_clean == 0,
                  status="CAUGHT" if how else "SURVIVED", caught_by=how)
    return result


def main() -> int:
    status = git_status()
    if status.strip():
        print("REFUSED: `git status --short` is not empty; commit or remove these first:")
        print(status.rstrip())
        return 2
    labels = [m.label for m in MUTATIONS]
    if len(labels) != len(set(labels)):
        print("REFUSED: duplicate mutation labels")
        return 2
    code, flagged, summary = run_pytest("tests/c5")
    print(f"baseline tests/c5: {summary}")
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

    code_final, flagged_final, summary_final = run_pytest("tests/c5")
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
    print(f"final tests/c5: {summary_final}")
    print(f"git status --short after the run: {'(empty)' if not status_after.strip() else status_after.rstrip()}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"c5-mutation-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"started": started, "baseline": summary, "final": summary_final,
                               "git_status_after": status_after, "caught": len(caught), "total": len(results),
                               "results": results}, indent=2), encoding="utf-8")
    print(f"result: {out.relative_to(ROOT).as_posix()} (git-ignored)")
    ok = (not survivors and not not_applied and not bad_restore and not bad_clean and code_final == 0
          and not status_after.strip())
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
