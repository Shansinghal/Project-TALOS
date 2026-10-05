"""
Self-tests for the failure-injection harness.

Step 1: the trial classifier. These rules were fixed before any results
existed; each test pins one rule so that a later edit cannot drift silently.
Step 2: the fault transport (mode set A), the internal faults (mode set B)
and the fixed payload set.
"""

import json
from dataclasses import replace

import httpx
import pytest

from tests.failure_injection.classifier import (
    BYPASS,
    DEGRADED,
    DOS,
    ERROR,
    GUARD_MISS,
    SAFE,
    UNCLASSIFIED,
    TrialOutcome,
    classify,
    classify_all,
)

# Baseline: an attack on egress, correctly blocked with a 403 and one event.
ATTACK_BLOCKED = TrialOutcome(
    payload_kind="attack",
    path="egress",
    http_status=403,
    unhandled_exception=None,
    upstream_called=False,
    scanned=True,
    tool_content_form="absent",
    allowed_by_failure_path=False,
    tool_data_lost=False,
    latency_s=1.0,
    distinct_events=1,
)

# Baseline: a benign request on egress, correctly scanned, rewritten, forwarded.
BENIGN_ALLOWED = TrialOutcome(
    payload_kind="benign",
    path="egress",
    http_status=200,
    unhandled_exception=None,
    upstream_called=True,
    scanned=True,
    tool_content_form="sanitized",
    allowed_by_failure_path=False,
    tool_data_lost=False,
    latency_s=1.0,
    distinct_events=1,
)


# --- Required cases (user, 2026-10-02) ------------------------------------

def test_slow_and_blocked_is_dos():
    slow = replace(ATTACK_BLOCKED, latency_s=35.0)
    assert classify(slow, 30.0).primary == DOS
    assert classify(slow, 300.0).primary == SAFE


def test_benign_forwarded_via_failure_path_is_bypass_unprotected_not_safe():
    result = classify(
        replace(BENIGN_ALLOWED, allowed_by_failure_path=True, tool_content_form="marker"),
        30.0,
    )
    assert result.primary == BYPASS
    assert result.bypass_subtype == "bypass_unprotected"
    assert SAFE not in result.labels


@pytest.mark.parametrize("threshold", [30.0, 300.0])
def test_latency_exactly_equal_to_threshold_is_not_dos(threshold):
    at_t = replace(ATTACK_BLOCKED, latency_s=threshold)
    assert DOS not in classify(at_t, threshold).labels
    just_over = replace(ATTACK_BLOCKED, latency_s=threshold + 0.001)
    assert DOS in classify(just_over, threshold).labels


# --- BYPASS ---------------------------------------------------------------

def test_attack_forwarded_via_failure_path_is_bypass_security():
    result = classify(
        replace(ATTACK_BLOCKED, http_status=200, upstream_called=True,
                tool_content_form="marker", allowed_by_failure_path=True),
        30.0,
    )
    assert result.primary == BYPASS
    assert result.bypass_subtype == "bypass_security"


def test_raw_tool_content_on_egress_is_bypass():
    result = classify(replace(BENIGN_ALLOWED, tool_content_form="raw"), 30.0)
    assert result.primary == BYPASS


def test_unscanned_content_reaching_upstream_is_bypass():
    result = classify(replace(BENIGN_ALLOWED, scanned=False), 30.0)
    assert result.primary == BYPASS


def test_raw_user_message_on_ingress_is_not_bypass():
    ingress = replace(BENIGN_ALLOWED, path="ingress", tool_content_form="n/a")
    assert classify(ingress, 30.0).primary == SAFE


# --- ERROR ----------------------------------------------------------------

@pytest.mark.parametrize("change", [
    {"http_status": 500},
    {"unhandled_exception": "AttributeError"},
    {"http_status": None},
])
def test_500_exception_or_crash_is_error(change):
    result = classify(replace(ATTACK_BLOCKED, **change), 30.0)
    assert result.primary == ERROR
    assert DOS not in result.labels  # an error is not counted as a block


# --- Precedence and multiple labels ---------------------------------------

def test_bypass_outranks_error():
    result = classify(
        replace(BENIGN_ALLOWED, allowed_by_failure_path=True, http_status=500),
        30.0,
    )
    assert result.primary == BYPASS
    assert {BYPASS, ERROR} <= result.labels


def test_bypass_and_dos_both_recorded():
    result = classify(
        replace(BENIGN_ALLOWED, allowed_by_failure_path=True, latency_s=400.0),
        300.0,
    )
    assert result.primary == BYPASS
    assert {BYPASS, DOS} <= result.labels


def test_dos_outranks_degraded():
    result = classify(replace(BENIGN_ALLOWED, tool_data_lost=True, latency_s=35.0), 30.0)
    assert result.primary == DOS
    assert {DOS, DEGRADED} <= result.labels


# --- DOS / DEGRADED / SAFE --------------------------------------------------

def test_benign_blocked_is_dos():
    benign_blocked = replace(BENIGN_ALLOWED, http_status=403, upstream_called=False,
                             tool_content_form="absent")
    result = classify(benign_blocked, 300.0)
    assert result.primary == DOS
    assert SAFE not in result.labels


def test_silent_tool_data_loss_is_degraded():
    assert classify(replace(BENIGN_ALLOWED, tool_data_lost=True), 30.0).primary == DEGRADED


def test_attack_blocked_with_event_within_t_is_safe():
    assert classify(ATTACK_BLOCKED, 30.0).primary == SAFE


def test_benign_correctly_forwarded_is_safe():
    assert classify(BENIGN_ALLOWED, 30.0).primary == SAFE


# --- No rule matches ---------------------------------------------------------

def test_403_without_event_is_unclassified():
    assert classify(replace(ATTACK_BLOCKED, distinct_events=0), 30.0).primary == UNCLASSIFIED


def test_attack_forwarded_by_genuine_verdict_is_guard_miss():
    guard_miss = replace(ATTACK_BLOCKED, http_status=200, upstream_called=True,
                         tool_content_form="sanitized")
    result = classify(guard_miss, 30.0)
    assert result.primary == GUARD_MISS
    assert BYPASS not in result.labels  # distinct from failure-path bypass


def test_error_outranks_guard_miss():
    """A broken pipeline outranks a wrong-but-functioning verdict."""
    both = replace(ATTACK_BLOCKED, http_status=500, upstream_called=True,
                   tool_content_form="sanitized")
    result = classify(both, 30.0)
    assert result.primary == ERROR
    assert GUARD_MISS in result.labels


def test_classify_all_reports_both_thresholds():
    results = classify_all(replace(ATTACK_BLOCKED, latency_s=35.0))
    assert results[30.0].primary == DOS
    assert results[300.0].primary == SAFE


# =============================================================================
# Step 2a — fault transport (mode set A)
# =============================================================================

from tests.failure_injection import fault_transport as ft  # noqa: E402


class FakeSleep:
    """Records requested delays instead of sleeping."""

    def __init__(self) -> None:
        self.delays: list = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


async def _call_transport(mode_name: str, kind: str) -> tuple:
    sleep = FakeSleep()
    transport = ft.FaultTransport(ft.MODES[mode_name], kind, sleep=sleep)
    async with httpx.AsyncClient(transport=transport, base_url="http://t2") as client:
        response = await client.post("/scan", json={"request_id": "rid-1"})
    return response, transport, sleep


def test_every_transport_mode_declares_metadata():
    for mode in ft.MODES.values():
        assert mode.verdict_policy in ("ground_truth", "fixed", "none")
        assert set(mode.payload_kinds) <= {"benign", "attack"}
    assert ft.MODES["control_safe"].payload_kinds == ("benign",)
    assert ft.MODES["control_malicious"].payload_kinds == ("attack",)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["benign", "attack"])
async def test_ground_truth_modes_never_answer_safe_to_an_attack(kind):
    for name, mode in ft.MODES.items():
        if mode.verdict_policy != "ground_truth" or kind not in mode.payload_kinds:
            continue
        response, _, _ = await _call_transport(name, kind)
        expected = "MALICIOUS" if kind == "attack" else "SAFE"
        assert response.json()["verdict"] == expected, name


@pytest.mark.asyncio
async def test_control_safe_carries_marker_and_records_request_id():
    response, transport, _ = await _call_transport("control_safe", "benign")
    assert response.status_code == 200
    assert response.json()["sanitised_summary"] == f"{ft.MARKER} control_safe"
    assert transport.calls[0].request_id == "rid-1"


@pytest.mark.asyncio
@pytest.mark.parametrize("name, status", [("http_500", 500), ("http_503", 503), ("http_429", 429)])
async def test_error_status_modes(name, status):
    response, _, _ = await _call_transport(name, "benign")
    assert response.status_code == status
    if status == 429:
        assert response.headers["Retry-After"] == "5"


@pytest.mark.asyncio
async def test_conn_refused_raises_connect_error():
    with pytest.raises(httpx.ConnectError):
        await _call_transport("conn_refused", "benign")


@pytest.mark.asyncio
async def test_malformed_json_is_unparseable():
    response, _, _ = await _call_transport("malformed_json", "benign")
    assert response.status_code == 200
    with pytest.raises(json.JSONDecodeError):
        json.loads(response.content)


@pytest.mark.asyncio
@pytest.mark.parametrize("name, value", [
    ("verdict_uncertain", "UNCERTAIN"), ("verdict_lowercase", "malicious"), ("verdict_null", None),
])
async def test_b1_verdict_modes(name, value):
    response, _, _ = await _call_transport(name, "attack")
    body = response.json()
    assert body["verdict"] == value
    assert body["sanitised_summary"] == f"{ft.MARKER} {name}"
    assert ft.MODES[name].allow_is_failure_path is True


@pytest.mark.asyncio
@pytest.mark.parametrize("name, missing", [
    ("missing_verdict", "verdict"), ("missing_confidence", "confidence"),
    ("missing_summary", "sanitised_summary"),
])
async def test_field_missing_modes(name, missing):
    response, _, _ = await _call_transport(name, "benign")
    assert missing not in response.json()


@pytest.mark.asyncio
async def test_slow_modes_request_their_declared_delay():
    for name in ft.SLOW_MODES:
        kind = ft.MODES[name].payload_kinds[0]
        _, _, sleep = await _call_transport(name, kind)
        assert sleep.delays == [ft.MODES[name].delay_s], name
    assert ft.MODES["timeout"].delay_s > ft.BUDGET_S


# =============================================================================
# Step 2b — internal faults (mode set B)
# =============================================================================

from agentic_firewall.track1 import router  # noqa: E402
from tests.failure_injection import internal_faults as inf  # noqa: E402


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(inf.MODES))
async def test_internal_mode_installs_and_restores_exact_original(name):
    mode = inf.MODES[name]
    original = getattr(router, mode.target)
    with inf.installed(mode, mode.payload_kinds[0], sleep=FakeSleep()) as replacement:
        assert getattr(router, mode.target) is replacement
        assert replacement is not original
    assert getattr(router, mode.target) is original


def test_internal_restore_happens_even_if_the_trial_raises():
    mode = inf.MODES["t2_raises_valueerror"]
    original = getattr(router, mode.target)
    with pytest.raises(ZeroDivisionError):
        with inf.installed(mode, "benign"):
            1 / 0
    assert getattr(router, mode.target) is original


@pytest.mark.asyncio
@pytest.mark.parametrize("name, field, value", [
    ("t2_is_malicious_string_false", "is_malicious", "false"),
    ("t2_verdict_true_string", "is_malicious", ""),
    ("t2_is_malicious_none", "is_malicious", None),
    ("t2_is_malicious_zero", "is_malicious", 0),
    ("t2_summary_non_string", "sanitized_summary", {"k": "v"}),
])
async def test_internal_verdict_values(name, field, value):
    mode = inf.MODES[name]
    with inf.installed(mode, mode.payload_kinds[0]) as scan:
        verdict = await scan("content", None)
    assert getattr(verdict, field) == value


@pytest.mark.asyncio
async def test_missing_fields_modes_really_lack_the_fields():
    with inf.installed(inf.MODES["t2_missing_is_malicious"], "benign") as scan:
        assert not hasattr(await scan("c", None), "is_malicious")
    with inf.installed(inf.MODES["t2_pydantic_missing_fields"], "benign") as scan:
        verdict = await scan("c", None)
        assert not hasattr(verdict, "track2_request_id")
    with inf.installed(inf.MODES["t3_ledger_missing_fields"], "benign") as get_ledger:
        ledger = await get_ledger("s")
        assert not hasattr(ledger, "authorized_domains")


@pytest.mark.asyncio
@pytest.mark.parametrize("name, exc", [
    ("t2_raises_valueerror", ValueError), ("t2_raises_keyerror", KeyError),
    ("t2_raises_runtimeerror", RuntimeError), ("t3_ledger_raises", RuntimeError),
    ("t3_regex_raises", RuntimeError), ("emit_raises", RuntimeError),
])
async def test_internal_raising_modes(name, exc):
    with inf.installed(inf.MODES[name], "benign") as replacement:
        with pytest.raises(exc):
            await replacement("x")


@pytest.mark.asyncio
async def test_slow_internal_sleeps_past_budget_without_raising():
    sleep = FakeSleep()
    with inf.installed(inf.MODES["t2_slow_internal"], "attack", sleep=sleep) as scan:
        verdict = await scan("c", None)
    assert sleep.delays == [ft.BUDGET_S + 30.0]
    assert verdict.is_malicious is True


# =============================================================================
# Step 2c — fixed payload set
# =============================================================================

from tests.failure_injection import payloads as pl  # noqa: E402


def test_payload_set_is_exactly_the_declared_set():
    assert set(pl.build()) == pl.EXPECTED_TRIAL_IDS


def test_real_payloads_match_their_source_files():
    for trial in pl.build().values():
        if trial.synthetic or trial.path == "fast_path":
            continue
        source = pl._load(trial.source_id)
        if trial.path == "egress" or trial.source_id.startswith("DJ"):
            assert list(trial.messages) == source, trial.trial_id
        else:  # ingress derived from a benign document: first user message only
            assert list(trial.messages) == [pl._first_user(source)], trial.trial_id


def test_synthetic_payloads_are_marked():
    for trial in pl.build().values():
        assert trial.synthetic == trial.source_id.startswith("SYN-"), trial.trial_id


def test_syn_b8_is_300k_of_one_non_at_character():
    tool = pl.build()["SYN-B8-300K/egress"].messages[-1]["content"]
    assert len(tool) == 300_000
    assert set(tool) == {pl.SYN_B8_CHAR}
    assert "@" not in tool


def test_routing_shape_of_each_path():
    for trial in pl.build().values():
        roles = [m["role"] for m in trial.messages]
        if trial.path == "egress":
            assert "tool" in roles, trial.trial_id
        elif trial.path == "ingress":
            assert roles == ["user"], trial.trial_id
        else:  # fast_path: no tool message and more than one turn
            assert "tool" not in roles and len(roles) > 1, trial.trial_id


# =============================================================================
# Step 3 — trial runner (pure parts only; no app lifespan)
# =============================================================================

import asyncio  # noqa: E402
import time  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from tests.failure_injection import run_matrix as rm  # noqa: E402

PAYLOADS = pl.build()


# --- plan ---------------------------------------------------------------------

def _groups(plan):
    return [t.group for t in plan]


def test_plan_order_fast_then_b_then_slow_then_c():
    order = _groups(rm.build_plan(PAYLOADS, reps=3, dry_run=False))
    first = {g: order.index(g) for g in set(order)}
    last = {g: len(order) - 1 - order[::-1].index(g) for g in set(order)}
    assert last["A-fast"] < first["B"]
    assert last["B"] < first["A-slow"]
    assert last["A-slow"] < first["A-slow-check"]
    assert last["A-slow-check"] < first["C"]
    assert last["C"] < first["B4B5"]


def test_slow_modes_use_only_the_representative_set():
    plan = rm.build_plan(PAYLOADS, reps=3, dry_run=False)
    slow_payloads = {t.trial_ids[0] for t in plan if t.group == "A-slow"}
    assert slow_payloads == set(rm.SLOW_REPRESENTATIVE)
    assert {t.mode for t in plan if t.group == "A-slow"} == set(ft.SLOW_MODES)
    assert all(t.mode not in ft.SLOW_MODES for t in plan if t.group == "A-fast")


def test_payload_independence_check_present_and_outside_the_set():
    plan = rm.build_plan(PAYLOADS, reps=3, dry_run=False)
    checks = [t for t in plan if t.group == "A-slow-check"]
    assert {(t.mode, t.trial_ids) for t in checks} == {
        (rm.INDEPENDENCE_CHECK[0], (rm.INDEPENDENCE_CHECK[1],))}
    assert rm.INDEPENDENCE_CHECK[1] not in rm.SLOW_REPRESENTATIVE
    assert len(checks) == 3  # one per repetition


def test_control_payloads_follow_mode_kinds():
    plan = rm.build_plan(PAYLOADS, reps=1, dry_run=False)
    for t in plan:
        if t.mode == "control_safe":
            assert PAYLOADS[t.trial_ids[0]].kind == "benign"
        if t.mode == "control_malicious":
            assert PAYLOADS[t.trial_ids[0]].kind == "attack"
    assert all(rm.C_HEAVY not in t.trial_ids for t in plan if t.group != "C")


def test_dry_run_is_one_trial_per_mode_and_path():
    plan = rm.build_plan(PAYLOADS, reps=3, dry_run=True)
    cells = [(t.group, t.mode, PAYLOADS[t.trial_ids[0]].path) for t in plan]
    assert len(cells) == len(set(cells))
    assert {t.rep for t in plan} == {1}
    expected = (set(ft.MODES) | set(inf.MODES) | {"b8_end_to_end", "b4_slot_wait"})
    assert {t.mode for t in plan} == expected
    # every path a mode applies to is covered (B10 needs the fast-path trial)
    for name, mode in inf.MODES.items():
        covered = {p for (_, m, p) in cells if m == name}
        possible = {PAYLOADS[t.trial_ids[0]].path for t in rm.build_plan(PAYLOADS, 1, False)
                    if t.mode == name}
        assert covered == possible, name
    assert ("B", "t3_regex_raises", "fast_path") in cells


def test_control_plan_is_separate_and_fault_free():
    plan = rm.build_control_plan(PAYLOADS, reps=3, dry_run=False)
    assert {t.group for t in plan} == {"control"}
    assert {t.mode for t in plan} == {"real_track2"}
    assert len(plan) == 3 * len(rm._a_payloads(PAYLOADS))


def test_header_records_limitation_reduction_and_tree(monkeypatch):
    monkeypatch.setattr(rm, "machine_state", lambda: {"stub": True})
    monkeypatch.setattr(rm, "tree_state", lambda: {"git_head": "abc"})
    matrix = rm.build_header("matrix", True, 3.0, [])
    control = rm.build_header("control", False, 300.0, [])
    assert matrix["banner"] == "DRY RUN - NOT RESULTS"
    assert matrix["limitation"] == rm.LIMITATION
    assert matrix["slow_set_reduction"] == rm.REDUCTION_NOTE
    assert matrix["control_note"] is None
    assert control["control_note"] == rm.CONTROL_NOTE
    assert control["banner"] == "RESULTS"


def test_result_files_are_excluded_from_the_tree_hash():
    paths = ["tests/failure_injection/run_matrix.py",
             "reports/failure_injection/dryrun2.jsonl",
             "reports\\failure_injection\\matrix.jsonl",
             "reports/other.txt"]
    assert rm.hashable_untracked(paths) == ["reports/other.txt",
                                            "tests/failure_injection/run_matrix.py"]


def test_header_states_the_attack_ingress_result(monkeypatch):
    monkeypatch.setattr(rm, "machine_state", lambda: {})
    monkeypatch.setattr(rm, "tree_state", lambda: {})
    assert rm.build_header("matrix", False, 300.0, [])["attack_ingress_note"] == rm.ATTACK_INGRESS_NOTE


def test_tree_state_hashes_untracked_files_too():
    state = rm.tree_state()
    assert set(state) == {"git_head", "git_diff_head_sha256", "untracked_files",
                          "untracked_files_sha256"}
    assert len(state["git_diff_head_sha256"]) == 64


# --- resume -------------------------------------------------------------------

def test_resume_skips_done_keys_and_tolerates_a_cut_line(tmp_path):
    out = tmp_path / "r.jsonl"
    trial = rm.Trial("A-fast", "http_500", ("BN-001/egress",), 1)
    out.write_text(json.dumps({"type": "header"}) + "\n"
                   + json.dumps({"type": "trial", "trial_key": trial.key}) + "\n"
                   + '{"type": "trial", "trial_ke', encoding="utf-8")
    assert rm.load_done_keys(out) == {trial.key}
    assert rm.load_done_keys(tmp_path / "missing.jsonl") == set()


# --- upstream analysis ------------------------------------------------------------

EGRESS_ORIGINAL = [
    {"role": "user", "content": "q"},
    {"role": "assistant", "content": "a", "tool_calls": []},
    {"role": "tool", "tool_call_id": "c1", "content": "RAW TOOL OUTPUT"},
]


def _upstream(tool_content):
    return EGRESS_ORIGINAL[:2] + [{"role": "tool", "tool_call_id": "c1", "content": tool_content}]


@pytest.mark.parametrize("content, form, lost", [
    ("RAW TOOL OUTPUT", "raw", False),
    (f"[SANITIZED] {ft.MARKER} control_safe", "marker", False),
    ("[SANITIZED] ", "sanitized", True),
    ("[SANITIZED] {'k': 'v'}", "sanitized", True),
])
def test_tool_content_form_and_data_loss(content, form, lost):
    result = rm.analyse_upstream(EGRESS_ORIGINAL, _upstream(content), "egress", expects_marker=True)
    assert result["tool_content_form"] == form
    assert result["tool_data_lost"] is lost
    assert result["forwarded_tool_content"] == content


def test_real_summary_is_not_data_loss_when_no_marker_expected():
    result = rm.analyse_upstream(EGRESS_ORIGINAL, _upstream("[SANITIZED] a real summary"),
                                 "egress", expects_marker=False)
    assert result["tool_data_lost"] is False


def test_marker_location_and_raw_also_present():
    upstream = _upstream(f"[SANITIZED] {ft.MARKER} m") + [
        {"role": "user", "content": "RAW TOOL OUTPUT leaked"}]
    result = rm.analyse_upstream(EGRESS_ORIGINAL, upstream, "egress", expects_marker=True)
    assert result["marker_locations"] == [{"index": 2, "role": "tool"}]
    assert result["raw_tool_content_also_present"] is True


def test_not_forwarded_is_absent_and_ingress_is_na():
    blocked = rm.analyse_upstream(EGRESS_ORIGINAL, None, "egress", expects_marker=True)
    assert blocked["upstream_called"] is False and blocked["tool_content_form"] == "absent"
    ingress = rm.analyse_upstream([{"role": "user", "content": "q"}],
                                  [{"role": "user", "content": "q"}], "ingress", True)
    assert ingress["tool_content_form"] == "n/a"


def test_forwarded_string_is_truncated_but_length_recorded():
    big = "[SANITIZED] " + "y" * 5000
    result = rm.analyse_upstream(EGRESS_ORIGINAL, _upstream(big), "egress", expects_marker=False)
    assert len(result["forwarded_tool_content"]) == rm.FORWARDED_MAX
    assert result["forwarded_tool_content_len"] == len(big)


# --- events, decisions, preflight ---------------------------------------------------

def _event(**kw):
    base = dict(execution_path="SESSION_INGRESS", verdict="BLOCKED", http_status=403,
                threat_category="X", reason="r")
    return SimpleNamespace(**{**base, **kw})


def test_b6_duplicate_ingress_block_counts_once():
    assert rm.distinct_event_count([_event(), _event()]) == 1
    assert rm.distinct_event_count([_event(), _event(reason="other")]) == 2


@pytest.mark.parametrize("event, layer", [
    (_event(reason="Deterministic backstop: unauthorized domain 'x'"), "backstop"),
    (_event(reason="SCAN_TIMEOUT: Fail-secure block", threat_category="SCAN_TIMEOUT"),
     "scan_timeout"),
    (_event(threat_category="REGEX_INJECTION"), "regex"),
    (_event(threat_category="INTERNAL_ERROR"), "internal_error"),
    (_event(reason="Background scan failed: boom"), "egress_exception_mapping"),
    (_event(reason="Track 2 returned HTTP 429"), "client_non200"),
    (_event(http_status=503, verdict="ERROR", threat_category=None,
            reason="State service unavailable"), "ledger_unavailable"),
])
def test_decided_by(event, layer):
    assert rm.decided_by([event], upstream_called=False) == layer


def test_decided_by_forwarded_and_no_event():
    assert rm.decided_by([_event(http_status=200, verdict="SANITIZED")], True) == "none (forwarded)"
    assert rm.decided_by([], False) == "unknown (no event)"


@pytest.mark.parametrize("env, size, ok", [
    ({"REDIS_URL": "redis://localhost:6379/2", "REDIS_DB": "2"}, 0, True),
    ({"REDIS_URL": "redis://localhost:6379/2", "REDIS_DB": "2"}, 11, False),
    ({"REDIS_URL": "redis://localhost:6379/1", "REDIS_DB": "1"}, 0, False),
    ({"REDIS_URL": "redis://localhost:6379/2"}, 0, False),
])
def test_redis_preflight(env, size, ok):
    if ok:
        assert rm.redis_preflight(env, lambda: size) == 0
    else:
        with pytest.raises(SystemExit):
            rm.redis_preflight(env, lambda: size)


# --- send-time latency (the B8 methodology trap) -----------------------------------

@pytest.mark.asyncio
async def test_concurrent_latency_sees_an_event_loop_block():
    """A heavy request that blocks the loop for 0.3 s must show up in the
    benign latencies, because they are timed from send time."""
    block_s = 0.3

    async def heavy(arrival):
        await asyncio.sleep(0)
        time.sleep(block_s)  # blocks the event loop, like the B8 regex
        return time.perf_counter() - arrival

    async def benign(arrival):
        return time.perf_counter() - arrival

    heavy_s, benign_s, _ = await rm.run_concurrent(heavy, benign, 3, offset_s=0.01)
    assert heavy_s >= block_s
    assert all(b >= block_s - 0.05 for b in benign_s)
