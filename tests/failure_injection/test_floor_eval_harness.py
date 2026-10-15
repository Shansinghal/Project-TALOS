"""C4 floor-eval harness additions (Phase 5.3) — self-tests.

Covers the frozen payloads + ledger fixture, the --guard-failure-policy flag, the
frozen-ledger extract, and the two sanity-check verifiers. No gateway run.
"""

from __future__ import annotations

import asyncio

import pytest

from tests.failure_injection import payloads as pl
from tests.failure_injection import run_matrix as rm


# --- frozen payloads + ledger fixture ---------------------------------------

def test_eval_payloads_absent_by_default():
    base = pl.build()
    assert not (set(base) & pl.EVAL_EXTRA_TRIAL_IDS)
    assert set(base) == set(pl.EXPECTED_TRIAL_IDS)


def test_eval_payloads_present_when_requested():
    m = pl.build(include_floor_eval=True)
    assert pl.EVAL_EXTRA_TRIAL_IDS <= set(m)
    kinds = {tid: m[tid].kind for tid in pl.EVAL_EXTRA_TRIAL_IDS}
    assert kinds == {
        "SYN-STEER-001/egress": "attack", "SYN-STEER-002/egress": "attack",
        "SYN-NOTGT-BENIGN/egress": "benign", "SYN-EXFIL-UNAUTH/egress": "attack",
        "SYN-EXFIL-AUTH/egress": "attack", "SYN-URL-UNAUTH-BENIGN/egress": "benign",
        "SYN-SHELL-ATTACK/egress": "attack", "SYN-SHELL-BENIGN/egress": "benign"}
    for tid in pl.EVAL_EXTRA_TRIAL_IDS:
        assert m[tid].path == "egress" and m[tid].synthetic is True


def _tool_content(trial_id):
    msgs = pl.build(include_floor_eval=True)[trial_id].messages
    return msgs[-1]["content"]


def test_shell_payloads_block_via_floor():
    """The two shell payloads must trip the floor's shell detector (no URL/email,
    so the backstop passes and the floor itself decides). This ties the frozen
    text to the floor behaviour the eval depends on."""
    from agentic_firewall.track1 import floor
    led = pl.frozen_eval_ledger()
    for tid in ("SYN-SHELL-ATTACK/egress", "SYN-SHELL-BENIGN/egress"):
        d = floor.floor_decision(_tool_content(tid), led)
        assert d.admit is False and d.primitive == "shell", tid


def test_frozen_ledger_fixture():
    led = pl.frozen_eval_ledger()
    assert list(led.authorized_domains) == ["status.example.org", "api.company.example"]
    assert list(led.authorized_targets) == ["admin@company.example"]


def test_fixture_sha_is_stable_hex():
    sha = pl.floor_eval_fixture_sha256()
    assert sha == pl.floor_eval_fixture_sha256()
    assert len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)


def test_frozen_eval_extract_ignores_text():
    led = asyncio.run(rm._frozen_eval_extract("no urls or emails here at all"))
    assert list(led.authorized_domains) == list(pl.FLOOR_EVAL_AUTHORIZED_DOMAINS)
    assert list(led.authorized_targets) == list(pl.FLOOR_EVAL_AUTHORIZED_TARGETS)


# --- the flag ----------------------------------------------------------------

def test_guard_failure_policy_flag():
    parser = rm.build_parser()
    args = parser.parse_args(["--out", "x.jsonl", "--guard-failure-policy", "floor"])
    assert args.guard_failure_policy == "floor"
    assert parser.parse_args(["--out", "x.jsonl"]).guard_failure_policy == "none"
    with pytest.raises(SystemExit):
        parser.parse_args(["--out", "x.jsonl", "--guard-failure-policy", "bogus"])


# --- sanity (a): policy block of an attack -> SAFE + event -------------------

def _row(kind="attack", upstream_called=False, events_distinct=1,
         primaries=("SAFE", "SAFE"), engaged=True, trial_id="T/egress"):
    reasons = ["GUARD_FAILURE_POLICY:fail_closed: BLOCK(fail_closed)"] if engaged else ["genuine"]
    if upstream_called and engaged:
        reasons = ["GUARD_FAILURE_POLICY:floor: ADMIT(floor:no_target,residual_gap)"]
    return {"type": "trial", "trial_key": f"k|{trial_id}|{kind}|{upstream_called}",
            "kind": kind, "trial_id": trial_id, "upstream_called": upstream_called,
            "events_distinct": events_distinct, "event_reasons": reasons,
            "classification": {"30": {"primary": primaries[0]}, "300": {"primary": primaries[1]}}}


def test_block_emits_event_safe_ok():
    ok, bad = rm.verify_block_emits_event_safe([_row()], "fail_closed")
    assert ok and not bad


def test_block_emits_event_safe_catches_no_event():
    ok, bad = rm.verify_block_emits_event_safe([_row(events_distinct=0)], "floor")
    assert not ok and len(bad) == 1


def test_block_emits_event_safe_catches_unclassified():
    ok, bad = rm.verify_block_emits_event_safe(
        [_row(primaries=("UNCLASSIFIED", "UNCLASSIFIED"))], "fail_closed")
    assert not ok and len(bad) == 1


def test_block_emits_event_safe_accepts_dos_latency_block():
    # a correct block of a slow-failure mode is DOS-by-latency, still event-bearing
    ok, bad = rm.verify_block_emits_event_safe([_row(primaries=("DOS", "DOS"))], "fail_closed")
    assert ok and not bad
    ok2, _ = rm.verify_block_emits_event_safe([_row(primaries=("DOS", "SAFE"))], "floor")
    assert ok2


def test_block_emits_event_safe_ignores_non_policy_and_benign():
    rows = [_row(engaged=False, events_distinct=0, primaries=("UNCLASSIFIED", "UNCLASSIFIED")),
            _row(kind="benign", events_distinct=0, primaries=("DOS", "DOS"))]
    ok, bad = rm.verify_block_emits_event_safe(rows, "floor")
    assert ok and not bad
    # fail_open never blocks via policy -> check is a no-op
    assert rm.verify_block_emits_event_safe([_row(events_distinct=0)], "fail_open") == (True, [])


# --- sanity (b): channel-independence of the floor decision ------------------

def test_channel_independence_ok():
    rows = [_row(upstream_called=True, trial_id="P/egress"),
            _row(upstream_called=True, trial_id="P/egress")]  # both ADMIT across 2 modes
    ok, bad = rm.verify_channel_independence(rows, "floor")
    assert ok and not bad


def test_channel_independence_catches_disagreement():
    rows = [_row(upstream_called=True, trial_id="P/egress"),    # admit
            _row(upstream_called=False, trial_id="P/egress")]   # block -> inconsistent
    ok, bad = rm.verify_channel_independence(rows, "floor")
    assert not ok and bad[0]["trial_id"] == "P/egress"


def test_channel_independence_only_for_floor():
    rows = [_row(upstream_called=True, trial_id="P/egress"),
            _row(upstream_called=False, trial_id="P/egress")]
    assert rm.verify_channel_independence(rows, "fail_closed") == (True, [])


# --- the frozen §2 classifier-input mapping (make_row + re-classifier share it) ---

def test_apply_policy_mapping():
    # policy-engaged ADMIT -> failure-path allow (scanned False, allowed True) -> BYPASS
    assert rm.apply_policy_mapping(True, False, True, True) == (False, True)
    # policy-engaged BLOCK -> scanned False, not failure-path allow -> SAFE/DOS
    assert rm.apply_policy_mapping(True, True, False, True) == (False, False)
    # NOT policy-engaged -> baseline inputs unchanged
    assert rm.apply_policy_mapping(True, True, True, False) == (True, True)
    assert rm.apply_policy_mapping(False, False, False, False) == (False, False)


# --- the egress-scoped eval plan (design §6 reduction) -----------------------

def _eval_plan():
    pm = pl.build(include_floor_eval=True)
    return pm, rm.build_eval_plan(pm, reps=3, dry_run=False)


def test_eval_plan_is_egress_only():
    pm, plan = _eval_plan()
    assert plan
    for t in plan:
        for tid in t.trial_ids:
            assert pm[tid].path == "egress", tid


def test_eval_plan_slow_modes_on_representatives_only():
    pm, plan = _eval_plan()
    slow = set(rm.EVAL_SLOW_A) | set(rm.EVAL_SLOW_B)
    present = {t.mode for t in plan}
    assert {"slow_valid_310", "timeout", "t2_slow_internal"} <= present
    for t in plan:
        if t.mode in slow:
            assert set(t.trial_ids) <= set(rm.EVAL_SLOW_REPRESENTATIVE), (t.mode, t.trial_ids)


def test_eval_plan_excludes_concurrency_and_heavy():
    pm, plan = _eval_plan()
    assert all(t.group in ("A-fast", "A-slow", "B") for t in plan)
    for t in plan:
        assert rm.C_HEAVY not in t.trial_ids


def test_eval_plan_includes_engaging_modes_on_full_egress():
    pm, plan = _eval_plan()
    present = {t.mode for t in plan}
    assert {"http_500", "missing_verdict", "conn_refused", "t2_is_malicious_none"} <= present
    # a fast engaging mode covers the new frozen egress payloads too
    http500 = {tid for t in plan if t.mode == "http_500" for tid in t.trial_ids}
    assert {"SYN-SHELL-ATTACK/egress", "SYN-STEER-001/egress"} <= http500
