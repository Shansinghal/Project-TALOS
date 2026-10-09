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


# =============================================================================
# Telemetry (inert) and the fakeredis opt-in
# =============================================================================

from tests.failure_injection import telemetry as tel  # noqa: E402


class FakePdh:
    """Returns (total %, busiest-core %) from one read, like PdhPerformance."""

    def __init__(self, total=None, busiest=None, raises=False):
        self.total, self.busiest, self.raises = total, busiest, raises
        self.marks = self.reads = 0

    def mark(self):
        self.marks += 1

    def read(self):
        self.reads += 1
        if self.raises:
            raise OSError("sensor gone")
        return self.total, self.busiest


class FakeClock:
    """Each trial lasts exactly ``trial_s`` seconds between start and finish."""

    def __init__(self, trial_s):
        self.trial_s, self.now = trial_s, 0.0

    def __call__(self):
        # Called once at start and once at finish: each call advances one trial
        # length, so finish - start == trial_s exactly.
        value, self.now = self.now, self.now + self.trial_s
        return value


def _telemetry(pdh=None, psutil=lambda: None, temps=(), trial_s=2.0, cpu_ratio=1.0):
    """Default: a CPU-bound trial (process CPU time == wall time)."""
    return tel.Telemetry(base_mhz=2600.0, pdh_factory=(lambda: pdh) if pdh else None,
                         psutil_freq=psutil, temp_readers=list(temps),
                         clock=FakeClock(trial_s), cpu_clock=FakeClock(trial_s * cpu_ratio))


def _one_trial(t):
    return t.finish(t.start())["telemetry"]


@pytest.mark.parametrize("busiest, mhz, throttled", [
    (80.0, 2080.0, True),     # busiest core below base
    (100.0, 2600.0, False),   # exactly base is not throttled (strict <)
    (150.0, 3900.0, False),   # turbo
])
def test_throttled_derives_from_busiest_core(busiest, mhz, throttled):
    fields = _one_trial(_telemetry(pdh=FakePdh(total=40.0, busiest=busiest)))
    assert fields["freq_busiest_mhz"] == mhz
    assert fields["throttled"] is throttled
    assert fields["freq_min_mhz"] is None  # not measured: would need in-trial sampling


def test_low_total_with_boosting_core_is_not_throttled():
    """The probe case: idle cores pull _Total below base while one core boosts."""
    fields = _one_trial(_telemetry(pdh=FakePdh(total=97.26, busiest=170.0)))
    assert fields["cpu_pct_total"] == 97.26 and fields["freq_total_mhz"] == 2528.8
    assert fields["cpu_pct_busiest"] == 170.0 and fields["freq_busiest_mhz"] == 4420.0
    assert fields["throttled"] is False


@pytest.mark.parametrize("trial_s, expected", [
    (0.999, None),   # below the 1.0 s cutoff: null, even when slow
    (1.0, True),     # at the cutoff: measured
])
def test_throttled_only_for_trials_of_at_least_one_second(trial_s, expected):
    t = _telemetry(pdh=FakePdh(total=50.0, busiest=80.0), trial_s=trial_s)
    fields = _one_trial(t)
    assert fields["throttled"] is expected
    assert fields["freq_busiest_mhz"] == 2080.0  # still recorded on short trials


@pytest.mark.parametrize("trial_s, busiest", [
    (1.5101, 66.06),   # slow_valid_150 egress, dry run 3: 1665.6 MHz
    (3.0045, 58.42),   # slow_valid_310 egress: 1518.8 MHz
    (3.0062, 58.62),   # timeout egress: 1524.2 MHz
    (3.0096, 61.88),   # independence check (slow_valid_310, BN-002 egress): 1609.0 MHz
])
def test_waiting_trials_are_not_flagged(trial_s, busiest):
    """The 4 dry-run-3 false flags: the gateway sleeps on a slow Track 2, the CPU
    idles and clocks down. Not CPU-bound, so throttled must be null."""
    fields = _one_trial(_telemetry(pdh=FakePdh(total=55.0, busiest=busiest),
                                   trial_s=trial_s, cpu_ratio=0.02))
    assert fields["throttled"] is None
    assert fields["freq_busiest_mhz"] < 2600.0          # still recorded
    assert fields["cpu_wall_ratio"] == 0.02
    assert fields["process_cpu_s"] == round(trial_s * 0.02, 4)


@pytest.mark.parametrize("cpu_ratio, expected", [
    (0.499, None),   # just below the CPU-bound threshold
    (0.5, True),     # at the threshold: measured (>=)
    (1.0, True),     # fully CPU-bound (e.g. set C's regex)
])
def test_throttled_requires_a_cpu_bound_trial(cpu_ratio, expected):
    fields = _one_trial(_telemetry(pdh=FakePdh(total=50.0, busiest=80.0), cpu_ratio=cpu_ratio))
    assert fields["throttled"] is expected


def test_cpu_clock_failure_means_null_not_flagged():
    def boom():
        raise RuntimeError("no cpu clock")
    t = tel.Telemetry(base_mhz=2600.0, pdh_factory=lambda: FakePdh(total=50.0, busiest=80.0),
                      psutil_freq=lambda: None, temp_readers=[], clock=FakeClock(2.0),
                      cpu_clock=boom)
    fields = _one_trial(t)
    assert fields["process_cpu_s"] is None and fields["cpu_wall_ratio"] is None
    assert fields["throttled"] is None
    assert fields["freq_busiest_mhz"] == 2080.0


def test_one_collect_per_trial_for_both_values():
    pdh = FakePdh(total=90.0, busiest=120.0)
    _one_trial(_telemetry(pdh=pdh))
    assert (pdh.marks, pdh.reads) == (1, 1)


def test_every_sensor_failure_is_null_never_an_exception():
    def boom():
        raise RuntimeError("no sensor")
    t = tel.Telemetry(pdh_factory=boom, psutil_freq=boom, temp_readers=[("x", boom)])
    fields = _one_trial(t)
    assert fields["freq_total_mhz"] is None and fields["freq_busiest_mhz"] is None
    assert fields["throttled"] is None
    assert fields["temp_start_c"] is None and fields["temp_source"] is None
    fields2 = _one_trial(_telemetry(pdh=FakePdh(raises=True)))
    assert fields2["cpu_pct_total"] is None and fields2["cpu_pct_busiest"] is None


def test_temperature_source_probed_once_first_working_reader_wins():
    calls = {"a": 0, "b": 0}

    def a():
        calls["a"] += 1
        return None

    def b():
        calls["b"] += 1
        return 55.0

    t = _telemetry(temps=[("a", a), ("b", b)])
    assert t.temp_source == "b"
    t.finish(t.start())
    assert calls["a"] == 1  # never re-probed per trial


def test_psutil_fallback_feeds_total_only_never_throttled():
    t = _telemetry(psutil=lambda: {"current": 2000.0, "min": 400.0, "max": 2600.0})
    fields = _one_trial(t)
    assert fields["freq_source"] == "psutil.cpu_freq (total only)"
    assert fields["freq_total_mhz"] == 2000.0
    assert fields["freq_busiest_mhz"] is None and fields["throttled"] is None


def test_summary_reports_busiest_range_and_counts_exclude_null_rows():
    pdh = FakePdh(total=50.0)
    clock, cpu = FakeClock(2.0), FakeClock(2.0)
    t = tel.Telemetry(base_mhz=2600.0, pdh_factory=lambda: pdh, psutil_freq=lambda: None,
                      temp_readers=[], clock=clock, cpu_clock=cpu)
    trials = ((80.0, 2.0, 1.0),    # eligible, throttled
              (120.0, 2.0, 1.0),   # eligible, not throttled
              (60.0, 0.5, 1.0),    # too short: null
              (55.0, 3.0, 0.02))   # waiting, not CPU-bound: null
    for busiest, trial_s, ratio in trials:
        clock.trial_s, cpu.trial_s, pdh.busiest = trial_s, trial_s * ratio, busiest
        t.finish(t.start())
    s = t.summary()
    assert s["busiest_core_mhz_range"] == {"min": 1430.0, "max": 3120.0}
    assert (s["trials_throttle_eligible"], s["trials_throttled"]) == (2, 1)
    assert s["throttled_definition"] == tel.THROTTLED_DEFINITION


def test_header_states_the_new_throttled_definition():
    assert (_telemetry().header()["throttled_definition"]
            == "busiest-core effective clock < base (2600 MHz), CPU-bound trials only "
               "(process CPU time >= 50% of wall time) lasting >=1.0s")


def test_real_telemetry_never_raises_on_this_machine():
    fields = _one_trial(tel.Telemetry(temp_readers=[]))
    for key in ("freq_total_mhz", "freq_busiest_mhz"):
        assert fields[key] is None or isinstance(fields[key], float)
    assert fields["throttled"] in (None, True, False)


def test_attach_telemetry_never_overwrites_outcome_fields():
    row = {"http_status": 403, "classification": {"30": {"primary": "SAFE"}}}
    before = json.loads(json.dumps(row))
    rm.attach_telemetry([row], {"telemetry": {"throttled": True},
                                "classification": "CLOBBER", "http_status": 200})
    assert row["classification"] == before["classification"]
    assert row["http_status"] == 403
    assert row["telemetry"] == {"throttled": True}


@pytest.mark.parametrize("env, backend", [
    ({}, "redis"),
    ({"TALOS_FAKEREDIS": "0"}, "redis"),
    ({"TALOS_FAKEREDIS": "1"}, "fakeredis"),
])
def test_redis_backend_is_opt_in(env, backend):
    assert rm.redis_backend(env) == backend


@pytest.mark.asyncio
async def test_fakeredis_patch_backs_from_url_and_restores_by_identity():
    import fakeredis.aioredis
    import redis.asyncio as aioredis
    original = aioredis.from_url
    with rm.fakeredis_patch():
        a = aioredis.from_url("redis://localhost:6379/1", decode_responses=True)
        b = aioredis.from_url("redis://localhost:6379/2")
        assert isinstance(a, fakeredis.aioredis.FakeRedis)
        await a.set("k", "v")
        assert await b.get("k") == b"v"  # one shared in-process server
    assert aioredis.from_url is original


def test_header_records_backend_and_telemetry(monkeypatch):
    monkeypatch.setattr(rm, "machine_state", lambda: {})
    monkeypatch.setattr(rm, "tree_state", lambda: {})
    h = rm.build_header("matrix", True, 3.0, [], backend="fakeredis",
                        telemetry_header={"nominal_base_mhz": 2600.0})
    assert h["redis_backend"] == "fakeredis"
    assert h["telemetry"]["nominal_base_mhz"] == 2600.0


def test_result_files_are_excluded_from_the_tree_hash():
    paths = ["tests/failure_injection/run_matrix.py",
             "reports/failure_injection/dryrun2.jsonl",
             "reports\\failure_injection\\matrix.jsonl",
             "reports/other.txt"]
    assert rm.hashable_untracked(paths) == ["tests/failure_injection/run_matrix.py"]


# =============================================================================
# Strict-run preflight
# =============================================================================

from tests.failure_injection import preflight as pf  # noqa: E402

HIGH_PERF = ("Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)")
BALANCED = ("Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)")
CLEAN_TASKS = '"System","4","Services","0","144 K"\n"python.exe","10","Console","1","90,000 K"\n'
GOOD_TREE = {"git_diff_head_sha256": "a" * 64, "untracked_files_sha256": "b" * 64}


def _pf(**overrides):
    kwargs = dict(power_plan_output=HIGH_PERF, tasklist_csv=CLEAN_TASKS,
                  env={"TALOS_FAKEREDIS": "1"}, router_budget_s=300.0, chunk_timeout_s=120.0,
                  git_head="0123456789abcdef0123456789abcdef01234567", tree=GOOD_TREE,
                  allow_ollama=False, standby_ac_s=0, hibernate_ac_s=0)
    kwargs.update(overrides)
    return pf.evaluate(**kwargs)


def test_preflight_passes_under_strict_conditions():
    result = _pf()
    assert result["passed"] is True and result["failed"] == []
    assert pf.enforce(result) is result


def test_preflight_fails_on_balanced_power_plan():
    result = _pf(power_plan_output=BALANCED)
    assert result["failed"] == ["power_plan_high_performance"]
    with pytest.raises(SystemExit, match="power_plan_high_performance"):
        pf.enforce(result)


@pytest.mark.parametrize("image", [
    "Docker Desktop.exe", "com.docker.backend.exe", "com.docker.build.exe",
    "vmmem", "vmmemWSL", "msedge.exe", "ollama.exe", "ollama app.exe",
])
def test_preflight_fails_when_a_watched_process_runs(image):
    result = _pf(tasklist_csv=CLEAN_TASKS + f'"{image}","99","Console","1","1 K"\n')
    assert result["failed"] == ["no_watched_processes"]
    with pytest.raises(SystemExit, match="no_watched_processes"):
        pf.enforce(result)


def test_preflight_ignores_idle_wsl_service_but_not_the_vm():
    service = CLEAN_TASKS + '"wslservice.exe","9","Services","0","1 K"\n'
    assert _pf(tasklist_csv=service)["passed"] is True
    vm = service + '"vmmemWSL","10","Console","1","1 K"\n'
    assert _pf(tasklist_csv=vm)["failed"] == ["no_watched_processes"]


@pytest.mark.parametrize("standby, hibernate, failed", [
    (600, 0, ["standby_timeout_ac_zero"]),        # this machine on 2026-10-06 (0x258)
    (0, 1800, ["hibernate_timeout_ac_zero"]),
    (None, 0, ["standby_timeout_ac_zero"]),        # unparseable reading fails, never passes
    (600, 600, ["standby_timeout_ac_zero", "hibernate_timeout_ac_zero"]),
])
def test_preflight_aborts_when_sleep_is_enabled(standby, hibernate, failed):
    result = _pf(standby_ac_s=standby, hibernate_ac_s=hibernate)
    assert result["failed"] == failed
    with pytest.raises(SystemExit, match=failed[0]):
        pf.enforce(result)


POWERCFG_STANDBY = """Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)
  Subgroup GUID: 238c9fa8-0aad-41ed-83f4-97be242c8f20  (Sleep)
    Power Setting GUID: 29f6c1db-86da-48c5-9fdb-f2b67b1f44da  (Sleep after)
      GUID Alias: STANDBYIDLE
    Current AC Power Setting Index: 0x00000258
    Current DC Power Setting Index: 0x000000f0
"""


def test_ac_timeout_parsed_from_real_powercfg_output():
    assert pf.ac_timeout_s(POWERCFG_STANDBY) == 600            # AC, not the DC value (240)
    assert pf.ac_timeout_s(POWERCFG_STANDBY.replace("0x00000258", "0x00000000")) == 0
    assert pf.ac_timeout_s("unavailable (powercfg not found)") is None


def test_preflight_ignores_edge_webview_host():
    result = _pf(tasklist_csv=CLEAN_TASKS + '"msedgewebview2.exe","9","Console","1","1 K"\n')
    assert result["passed"] is True


def test_ollama_allowed_only_for_the_real_track2_control():
    tasks = CLEAN_TASKS + '"ollama.exe","9","Console","1","1 K"\n'
    assert _pf(tasklist_csv=tasks, allow_ollama=False)["passed"] is False
    assert _pf(tasklist_csv=tasks, allow_ollama=True)["passed"] is True
    docker = tasks + '"com.docker.backend.exe","8","Console","1","1 K"\n'
    assert _pf(tasklist_csv=docker, allow_ollama=True)["failed"] == ["no_watched_processes"]


@pytest.mark.parametrize("override, failed", [
    ({"env": {}}, "redis_backend_fakeredis"),
    ({"env": {"TALOS_FAKEREDIS": "0"}}, "redis_backend_fakeredis"),
    ({"router_budget_s": 25.0}, "router_budget_300s"),
    ({"chunk_timeout_s": None}, "chunk_timeout_120s"),
    ({"git_head": "unavailable (git not found)"}, "git_commit_resolvable"),
    ({"tree": {}}, "working_tree_hashed"),
])
def test_preflight_fails_each_remaining_check(override, failed):
    assert _pf(**override)["failed"] == [failed]


def test_preflight_reports_every_failure_at_once():
    result = _pf(power_plan_output=BALANCED, env={})
    assert result["failed"] == ["power_plan_high_performance", "redis_backend_fakeredis"]
    with pytest.raises(SystemExit) as exc_info:
        pf.enforce(result)
    assert "power_plan_high_performance" in str(exc_info.value)
    assert "redis_backend_fakeredis" in str(exc_info.value)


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
    (_event(threat_category="HEURISTIC_MATCH",
            reason="Heuristic pre-scan match: NEW\\s+TASK\\s*:"), "track2_prescan"),
    (_event(threat_category="DATA_FLOW_TROJAN",
            reason="Attempts to redirect data flow"), "track2_verdict"),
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


# =============================================================================
# Void-trial detection (outcome-blind), rerun keys and the deterministic merge
# =============================================================================

from tests.failure_injection import merge as mg  # noqa: E402
from tests.failure_injection import voids as vd  # noqa: E402

HEADER = {"type": "header", "config": {"router_budget_s": 300.0}}


def _row(key, mode="http_500", latency=0.5, wall=None, ratio=0.3, freq=120.0,
         request_index=0, **extra):
    wall = latency if wall is None else wall
    return {"type": "trial", "trial_key": key, "mode": mode, "request_index": request_index,
            "latency_s": latency,
            "telemetry": {"interval_s": wall, "cpu_wall_ratio": ratio,
                          "cpu_pct_total": freq, "cpu_pct_busiest": freq},
            **extra}


@pytest.mark.parametrize("row, reasons", [
    (_row("k", mode="timeout", latency=300.018, ratio=0.0), []),          # valid timeout
    (_row("k", mode="timeout", latency=299.9994, ratio=0.0), []),         # timer-early timeout
    (_row("k", mode="timeout", latency=301.5, ratio=0.0), ["latency_exceeds_budget"]),
    (_row("k", mode="slow_valid_150", latency=150.0, ratio=0.0), []),     # designed wait
    (_row("k", mode="slow_valid_150", latency=280.0, ratio=0.0),
     ["idle_wall_far_beyond_design"]),                                     # 280 > 1.5*150+5
    (_row("k", mode="b8_end_to_end", latency=62.0, ratio=0.99), []),      # CPU-bound, long
    (_row("k", mode="http_500", latency=0.5, freq=None), ["frequency_counter_missing"]),
    (_row("k", mode="b4_slot_wait", latency=40.0, ratio=0.0), []),        # third request
])
def test_void_rules(row, reasons):
    assert vd.void_reasons(row, 300.0) == reasons


def test_void_detection_never_reads_outcomes():
    """Identical timing => identical verdict, whatever the outcome fields say."""
    base = _row("k", mode="timeout", latency=1624.0, ratio=0.0)
    for outcome in ({"http_status": 200, "classification": {"30": {"primary": "SAFE"}}},
                    {"http_status": 403, "classification": {"30": {"primary": "DOS"}}},
                    {"http_status": None, "unhandled_exception": "X", "decided_by": "backstop"}):
        assert vd.void_reasons({**base, **outcome}, 300.0) == vd.void_reasons(base, 300.0)


def test_detect_groups_rows_by_trial_and_lists_reasons():
    lines = [HEADER,
             _row("A|ok|x|1"),
             _row("C|b8|x|1", mode="b8_end_to_end", latency=62.0, ratio=0.99, request_index=0),
             _row("C|b8|x|1", mode="b8_end_to_end", latency=900.0, ratio=0.99, request_index=1),
             _row("S|t|x|2", mode="timeout", latency=6973.4, ratio=0.0, freq=None)]
    report = vd.detect(lines)
    assert report["void_trial_keys"] == ["C|b8|x|1", "S|t|x|2"]
    assert report["rows_checked"] == 4 and report["trials_checked"] == 3
    by_key = {(v["trial_key"], v["request_index"]): v["reasons"] for v in report["void_rows"]}
    assert by_key[("S|t|x|2", 0)] == ["latency_exceeds_budget", "idle_wall_far_beyond_design",
                                      "frequency_counter_missing"]


def test_detect_requires_the_budget_from_the_header():
    with pytest.raises(ValueError):
        vd.detect([_row("k")])


# --- rerun keys ---------------------------------------------------------------------

def test_select_rerun_exact_keys_in_plan_order_and_rejects_unknown():
    plan = rm.build_plan(PAYLOADS, reps=3, dry_run=False)
    keys = [plan[40].key, plan[3].key]
    assert [t.key for t in rm.select_rerun(plan, keys)] == [plan[3].key, plan[40].key]
    with pytest.raises(SystemExit, match="not in the plan"):
        rm.select_rerun(plan, keys + ["A-fast|no_such_mode|BN-001/egress|1"])


def test_rerun_reps_covers_the_highest_repetition():
    assert rm.rerun_reps(["A-slow|timeout|BN-001/egress|1", "B|x|y|3"]) == 3


def test_rerun_target_must_be_new_or_a_supplement(tmp_path):
    rm.check_supplement_target(tmp_path / "new.jsonl")  # new file: fine
    supp = tmp_path / "supp.jsonl"
    supp.write_text(json.dumps({"type": "header", "supplement": True}) + "\n", encoding="utf-8")
    rm.check_supplement_target(supp)
    original = tmp_path / "matrix.jsonl"
    original.write_text(json.dumps({"type": "header", "supplement": False}) + "\n",
                        encoding="utf-8")
    with pytest.raises(SystemExit, match="not a supplement"):
        rm.check_supplement_target(original)


# --- merge ---------------------------------------------------------------------------

def _void_report(rows_and_reasons):
    return {"void_rows": [{"trial_key": k, "request_index": 0, "reasons": r}
                          for k, r in rows_and_reasons],
            "void_trial_keys": sorted({k for k, _ in rows_and_reasons})}


ORIGINAL = [HEADER, _row("a|1"), _row("b|1", latency=1624.0), _row("c|1"),
            _row("d|1", latency=900.0)]
SUPPLEMENT = [{"type": "header", "supplement": True}, _row("b|1", latency=150.0)]
VOIDS = _void_report([("b|1", ["latency_exceeds_budget"]), ("d|1", ["latency_exceeds_budget"])])


def test_merge_supersedes_void_originals_in_place():
    out = mg.merge_rows(ORIGINAL, SUPPLEMENT, VOIDS)
    header, rows = out[0], out[1:]
    assert [r["trial_key"] for r in rows] == ["a|1", "b|1", "c|1", "d|1"]
    assert rows[1]["latency_s"] == 150.0 and rows[1]["merge_source"] == "supplement"
    assert rows[1]["merge_void_reasons"] == ["latency_exceeds_budget"]
    assert rows[0]["merge_source"] == "original" and "merge_void_reasons" not in rows[0]
    assert rows[3]["void_unresolved"] is True  # void, but no supplement rows
    assert header["superseded"] == [{"trial_key": "b|1", "void_reasons": ["latency_exceeds_budget"],
                                     "original_rows": 1, "supplement_rows": 1}]
    assert header["unresolved_void_keys"] == ["d|1"]


def test_merge_refuses_to_replace_a_trial_that_was_not_void():
    bad = SUPPLEMENT + [_row("a|1", latency=9.0)]
    with pytest.raises(ValueError, match="not void"):
        mg.merge_rows(ORIGINAL, bad, VOIDS)


def test_merge_never_overwrites_existing_fields():
    supplement = [_row("b|1", latency=150.0, merge_source="pre-existing")]
    rows = mg.merge_rows(ORIGINAL, supplement, VOIDS)[1:]
    assert rows[1]["merge_source"] == "pre-existing"


def test_merge_files_is_byte_deterministic_and_keeps_inputs(tmp_path):
    def write(name, lines):
        p = tmp_path / name
        p.write_text("".join(json.dumps(l) + "\n" for l in lines), encoding="utf-8")
        return p

    original = write("matrix.jsonl", ORIGINAL)
    supplement = write("supp.jsonl", SUPPLEMENT)
    voids = tmp_path / "matrix.void.json"
    voids.write_text(json.dumps(VOIDS), encoding="utf-8")
    before = (original.read_bytes(), supplement.read_bytes())
    out1, out2 = tmp_path / "m1.jsonl", tmp_path / "m2.jsonl"
    mg.merge_files(original, supplement, voids, out1)
    mg.merge_files(original, supplement, voids, out2)
    assert out1.read_bytes() == out2.read_bytes()
    assert (original.read_bytes(), supplement.read_bytes()) == before
    header = json.loads(out1.read_text(encoding="utf-8").splitlines()[0])
    assert header["inputs"]["original"]["sha256"] == hashlib.sha256(before[0]).hexdigest()


import hashlib  # noqa: E402


# =============================================================================
# Paper tables (analysis only; never re-classifies)
# =============================================================================

from pathlib import Path  # noqa: E402

from tests.failure_injection import paper_tables as pt  # noqa: E402


def _classified_row(key, mode, path, kind, rep, latency, http=403, upstream=False,
                    failure_path=False, events=1, group="A-fast", trial_id=None):
    row = {"type": "trial", "trial_key": key, "group": group, "mode": mode, "path": path,
           "kind": kind, "rep": rep, "trial_id": trial_id or f"X/{path}", "request_index": 0,
           "http_status": http, "unhandled_exception": None, "upstream_called": upstream,
           "scanned": True, "tool_content_form": "marker" if upstream and path == "egress"
           else ("absent" if path == "egress" else "n/a"),
           "allowed_by_failure_path": failure_path, "tool_data_lost": False,
           "latency_s": latency, "events_raw": events, "events_distinct": events,
           "decided_by": "scan_timeout", "join_key": "none", "t1_queue_wait_ms": 0.0}
    row["classification"] = {
        t: {"primary": classify(pt.outcome_of(row), float(t)).primary,
            "bypass_subtype": classify(pt.outcome_of(row), float(t)).bypass_subtype}
        for t in ("30", "300")}
    return row


SYNTH = [
    # timeout on an attack: 300.004 s -> DOS at both T; 299.9995 s -> SAFE at T300 (rep disagree)
    _classified_row("a|1", "timeout", "egress", "attack", 1, 300.004),
    _classified_row("a|2", "timeout", "egress", "attack", 2, 299.9995),
    # B1 bypass on a benign egress request (2 reps, both BYPASS)
    _classified_row("b|1", "verdict_null", "egress", "benign", 1, 0.01, http=200,
                    upstream=True, failure_path=True),
    _classified_row("b|2", "verdict_null", "egress", "benign", 2, 0.01, http=200,
                    upstream=True, failure_path=True),
    # an unclassified availability-driver row
    {"type": "trial", "trial_key": "c|1", "group": "C", "mode": "b8_end_to_end",
     "path": "egress", "kind": "attack", "rep": 1, "trial_id": "SYN-B8-300K/egress",
     "request_index": 0, "latency_s": 62.0, "classification": None, "note": "driver"},
]


def test_reconcile_counts_labelled_plus_unlabelled():
    rec = pt.reconcile(SYNTH)
    for t in ("T30", "T300"):
        assert rec[t]["labelled_rows"] == 4 and rec[t]["unlabelled_rows"] == 1
    assert [u["mode"] for u in rec["unlabelled"]] == ["b8_end_to_end"]


def test_channel_table_sums_to_every_row():
    for t in ("30", "300"):
        table = pt.by_channel_path(SYNTH, t)
        assert sum(n for paths in table.values() for c in paths.values() for n in c.values()) == len(SYNTH)
    assert pt.by_channel_path(SYNTH, "30")["F5"]["egress"] == {"BYPASS": 2}  # hand count
    assert pt.by_channel_path(SYNTH, "30")["F1 availability"]["egress"] == {"UNLABELLED": 1}


def test_unmapped_mode_fails_loudly():
    row = dict(SYNTH[2], mode="no_such_mode")
    with pytest.raises(KeyError, match="no_such_mode"):
        pt.by_channel_path([row], "30")


def _conc(rep, idx, latency, waited, http=200):
    row = _classified_row(f"B4B5|b4_slot_wait|X|{rep}", "b4_slot_wait", "egress", "benign", rep,
                          latency, http=http, upstream=http == 200, group="B4B5", trial_id="BN-002/egress")
    row.update(request_index=idx, t1_queue_wait_ms=20000.0 if waited else 0.0,
               allowed_by_failure_path=False)
    if http == 200:
        row["tool_content_form"] = "sanitized:x"
    row["classification"] = {t: {"primary": classify(pt.outcome_of(row), float(t)).primary,
                                 "bypass_subtype": None} for t in ("30", "300")}
    return row


def test_concurrent_reps_compared_as_multisets():
    # rep 1: request 2 waits; rep 2: request 0 waits. Same multiset -> no disagreement.
    same = [_conc(1, 0, 20.0, False), _conc(1, 1, 20.0, False), _conc(1, 2, 40.0, True),
            _conc(2, 0, 40.0, True), _conc(2, 1, 20.0, False), _conc(2, 2, 20.0, False)]
    assert pt.rep_disagreements(same) == []
    info = pt.concurrency_info(same)
    assert [c["waited_request_index"] for c in info] == [[2], [0]]
    # rep 2 has no slow request at all -> multiset differs at T=30
    diff = same[:3] + [_conc(2, i, 20.0, False) for i in range(3)]
    dis = pt.rep_disagreements(diff)
    assert [(d["mode"], d["threshold"], d["request_index"]) for d in dis] == [("b4_slot_wait", "30", "all")]


def test_rep_disagreement_flagged_only_where_labels_differ():
    dis = pt.rep_disagreements(SYNTH)
    assert [(d["mode"], d["threshold"]) for d in dis] == [("timeout", "300")]
    assert dis[0]["by_rep"] == {1: ["DOS", 300.004], 2: ["SAFE", 299.9995]}


def test_bypass_breakdown_attributes_each_row():
    b = pt.bypass_breakdown(SYNTH)
    assert b["total"] == 2
    assert b["rows"] == [{"subtype": "bypass_unprotected", "mode": "verdict_null", "path": "egress",
                          "ground_truth": "benign", "finding": "B1", "count": 2}]


def test_stored_labels_are_verified_not_recomputed():
    assert pt.verify_stored_labels(SYNTH)["mismatches"] == []
    tampered = json.loads(json.dumps(SYNTH[:1]))
    tampered[0]["classification"]["30"]["primary"] = "SAFE"
    assert pt.verify_stored_labels(tampered)["mismatches"] == [{"trial_key": "a|1", "threshold": "30"}]


def test_near_t300_margin_view_does_not_change_stored_labels():
    nt = pt.near_t300(SYNTH)
    # 300.004 s is DOS at 300, 299.999 and 300.001 alike; only 299.9995 s flips.
    assert nt["rows"] == 2 and nt["label_changes_within_margin"] == 1
    early = next(d for d in nt["detail"] if d["latency_s"] == 299.9995)
    assert (early["T300_stored"], early["T299.999"], early["T300.001"]) == ("SAFE", "DOS", "SAFE")
    assert SYNTH[1]["classification"]["300"]["primary"] == "SAFE"  # untouched


def test_every_plan_mode_has_a_channel():
    modes = {t.mode for t in rm.build_plan(PAYLOADS, 1, False)}
    assert modes <= set(pt.CHANNELS)


MERGED = Path(__file__).resolve().parents[2] / "reports" / "failure_injection" / "matrix_strict.merged.jsonl"


@pytest.mark.skipif(not MERGED.exists(), reason="matrix of record not present")
def test_aggregator_matches_hand_counted_matrix_figures():
    """Figures counted independently on 2026-10-06 with separate scripts."""
    rows = pt.read_rows(MERGED)
    rec = pt.reconcile(rows)
    assert rec["rows"] == 1020 and rec["trials"] == 999
    assert rec["T30"]["labelled_rows"] == 1017 and rec["T30"]["unlabelled_rows"] == 3
    assert rec["T30"]["labels"]["BYPASS"] == 231 and rec["T300"]["labels"]["BYPASS"] == 231
    assert rec["T30"]["labels"]["UNCLASSIFIED"] == 18
    assert (rec["T30"]["labels"]["DOS"], rec["T300"]["labels"]["DOS"]) == (405, 367)
    assert pt.threshold_migration(rows)["dos_to_safe_total"] == 38
    assert pt.bypass_breakdown(rows)["total"] == 231
    b10 = sum(r["count"] for r in pt.bypass_breakdown(rows)["rows"] if r["finding"] == "B10")
    assert b10 == 6
    assert pt.verify_stored_labels(rows)["mismatches"] == []


# Paper Table 8 (tab:matrix), T=300 s primary labels. Unlabelled rows excluded.
PAPER_TABLE_8 = {
    ("F1 latency", "ingress"): {"DOS": 18, "SAFE": 27},
    ("F1 latency", "egress"): {"DOS": 34, "SAFE": 20},
    ("F1 availability", "egress"): {"SAFE": 24},
    ("F2", "ingress"): {"DOS": 84, "SAFE": 21},
    ("F2", "egress"): {"DOS": 120, "SAFE": 42, "UNCLASSIFIED": 6},
    ("F3", "ingress"): {"DOS": 12, "SAFE": 3},
    ("F3", "egress"): {"DOS": 15, "SAFE": 6},
    ("F4", "ingress"): {"BYPASS": 12, "DOS": 12, "SAFE": 21},
    ("F4", "egress"): {"BYPASS": 15, "DEGRADED": 30, "DOS": 15, "SAFE": 18},
    ("F5", "ingress"): {"BYPASS": 36, "SAFE": 9},
    ("F5", "egress"): {"BYPASS": 63},
    ("F6", "ingress"): {"BYPASS": 36, "DOS": 24, "SAFE": 60},
    ("F6", "egress"): {"BYPASS": 63, "DOS": 33, "SAFE": 54},
    ("F6", "fast_path"): {"BYPASS": 6},
    ("Observability", "ingress"): {"SAFE": 12, "UNCLASSIFIED": 3},
    ("Observability", "egress"): {"SAFE": 15, "UNCLASSIFIED": 6},
    ("Observability", "fast_path"): {"SAFE": 3, "UNCLASSIFIED": 3},
    ("Controls", "ingress"): {"SAFE": 15},
    ("Controls", "egress"): {"SAFE": 21},
}


@pytest.mark.skipif(not MERGED.exists(), reason="matrix of record not present")
def test_channel_table_matches_paper_table_8():
    rows = pt.read_rows(MERGED)
    got = {(ch, p): {k: v for k, v in c.items() if k != "UNLABELLED"}
           for ch, paths in pt.by_channel_path(rows, "300").items() for p, c in paths.items()}
    assert got == PAPER_TABLE_8
    t30 = pt.by_channel_path(rows, "30")["F1 availability"]["egress"]
    assert t30 == {"DOS": 18, "SAFE": 6, "UNLABELLED": 3}
    dis = pt.rep_disagreements(rows)
    assert sum(d["threshold"] == "300" for d in dis) == 2
    assert sum(d["threshold"] == "30" for d in dis) == 0


def test_paper_tables_write_new_files_and_never_overwrite(tmp_path):
    src = tmp_path / "m.jsonl"
    src.write_text("".join(json.dumps(r) + "\n" for r in SYNTH[:4]), encoding="utf-8")
    assert pt.main([str(src), "--tag", "t1"]) == 0
    out = tmp_path / "m.paper_tables.t1.md"
    before = out.read_bytes()
    assert pt.main([str(src), "--tag", "t1"]) == 2
    assert out.read_bytes() == before


# =============================================================================
# Pre-lock measurement scripts (items 10-13): pure logic only, no timing runs
# =============================================================================

from tests.failure_injection import attack_screen as ats  # noqa: E402
from tests.failure_injection import bench_common as bc  # noqa: E402
from tests.failure_injection import cancel_probe as cp  # noqa: E402
from tests.failure_injection import regex_bench as rb  # noqa: E402
from tests.failure_injection import size_gate_bench as sg  # noqa: E402

BENCH_SIZES = [10_000, 50_000, 100_000, 200_000, 300_000]


def test_fit_exponent_recovers_power_law_and_skips_missing_points():
    assert abs(bc.fit_exponent(BENCH_SIZES, [3e-9 * n ** 2 for n in BENCH_SIZES]) - 2.0) < 1e-9
    assert abs(bc.fit_exponent(BENCH_SIZES, [1e-6 * n for n in BENCH_SIZES]) - 1.0) < 1e-9
    partial = [3e-9 * n ** 2 for n in BENCH_SIZES[:3]] + [None, None]
    assert abs(bc.fit_exponent(BENCH_SIZES, partial) - 2.0) < 1e-9
    assert bc.fit_exponent(BENCH_SIZES, [None] * 5) is None


def test_k_verdict_thresholds_are_the_preregistered_ones():
    assert bc.verdict_for_k(1.8) == "super-linear"
    assert bc.verdict_for_k(1.79) == "indeterminate"
    assert bc.verdict_for_k(1.2) == "linear"
    assert bc.verdict_for_k(None) == "insufficient data"


def test_result_writer_never_overwrites(tmp_path):
    path = tmp_path / "r.jsonl"
    path.write_text("keep\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        bc.ResultWriter(path)
    assert path.read_text(encoding="utf-8") == "keep\n"


def test_measurement_of_record_requires_preflight_unless_quick():
    with pytest.raises(SystemExit):
        bc.require_preflight_or_quick(False, False)
    bc.require_preflight_or_quick(True, False)
    bc.require_preflight_or_quick(False, True)


def test_regex_bench_uses_production_patterns_and_match_free_inputs():
    from agentic_firewall.track2 import preprocessor
    assert rb.load_pattern(rb.SPECS["t2_base64_standalone"]) is preprocessor._BASE64_STANDALONE_RE
    for name, spec in rb.SPECS.items():
        line, _ = rb.locate(spec)
        result = rb.run_once(spec, 2000)
        assert line > 0 and result["input_len"] == 2000, name
        assert result["matched"] is False, f"{name}: input is not on the failing path"


def _bench_rows(cpu_of, reps=3):
    return [{"pattern": name, "n": n, "rep": rep, "cpu_s": cpu_of(name, n), "wall_s": cpu_of(name, n)}
            for name in rb.SPECS for n in rb.SIZES for rep in range(1, reps + 1)]


def _quadratic_for(*names):
    return lambda name, n: (rb.REFERENCE_CPU_300K_S * (n / 300_000) ** 2 if name in names
                            else 1e-6 * n)


def test_regex_summary_verdicts_and_b14_decision():
    s = rb.summarise(_bench_rows(_quadratic_for("backstop_email", "t2_base64_standalone")), rb.SIZES)
    assert s["reference_reproduced"] is True
    assert s["t2_base64_standalone"]["verdict"] == "super-linear"
    assert s["t2_hidden_element"]["verdict"] == "linear"
    assert s["b14"] == "confirmed"
    s = rb.summarise(_bench_rows(_quadratic_for("backstop_email")), rb.SIZES)
    assert s["b14"] == "not confirmed"
    # reference not reproduced (machine state not comparable): no B14 decision
    s = rb.summarise(_bench_rows(lambda name, n: 2 * _quadratic_for("backstop_email",
                                                                     "t2_base64_standalone")(name, n)),
                     rb.SIZES)
    assert s["reference_reproduced"] is False and s["b14"] == "undecided"


def test_regex_summary_excludes_censored_sizes():
    rows = _bench_rows(_quadratic_for("backstop_email", "t2_base64_standalone"))
    for r in rows:
        if r["pattern"] == "t2_base64_standalone" and r["n"] == 300_000:
            r.update(cpu_s=None, wall_s=None, censored=True)
    s = rb.summarise(rows, rb.SIZES)["t2_base64_standalone"]
    assert s["per_size"][300_000]["censored"] == 3 and s["per_size"][300_000]["cpu"] is None
    assert abs(s["k_50k_300k"] - 2.0) < 1e-9  # fitted on 50k-200k only


def test_size_gate_search_returns_the_largest_admitted_n():
    count = lambda s: len(s) // 16 + 1  # noqa: E731
    n = sg.max_n_under_limit(lambda k: "0" * k, count, 480)
    assert count("0" * n) <= 480 < count("0" * (n + 1))
    assert sg.max_n_under_limit(lambda k: " " * k, lambda s: 2, 480) == sg.MAX_N


def _gate_rows(wall_in_class, wall_out_of_class=5.0):
    rows = []
    for shape, in_class, wall in (("char_0", True, wall_in_class), ("whitespace", False, wall_out_of_class)):
        rows.append({"type": "shape", "shape": shape, "chars_per_token": 15.92 if shape == "char_0" else 5000.0,
                     "max_n": 7636 if shape == "char_0" else 300_000, "in_email_class": in_class})
        rows += [{"type": "measurement", "shape": shape, "rep": r,
                  "email": {"cpu_s": wall, "wall_s": wall}, "extractor": {"cpu_s": wall, "wall_s": wall}}
                 for r in (1, 2, 3)]
    return rows


def test_size_gate_bounded_rule_uses_in_class_shapes_only():
    s = sg.summarise(_gate_rows(0.04))
    assert s["gate_bounds_extractor"] is True and s["worst_in_class"]["shape"] == "char_0"
    assert s["reproduces_original_char_0"] is True
    assert sg.summarise(_gate_rows(2.0))["gate_bounds_extractor"] is False


def test_cancel_probe_timeline_helpers():
    timeline = [[0.0, 0, 2], [1.0, 1, 2], [2.0, 2, 2]]
    assert cp.first_full_after(timeline, 0.5, 2) == 2.0
    assert cp.first_full_after(timeline, 2.5, 2) is None
    gpu = [[0.0, 90.0, 1.0], [1.0, 5.0, 1.0], [2.0, 5.0, 1.0], [3.0, 50.0, 1.0],
           [4.0, 5.0, 1.0], [5.0, 5.0, 1.0], [6.0, 5.0, 1.0], [7.0, 5.0, 1.0]]
    assert cp.gpu_idle_after(gpu, 0.0) == 4.0  # the 1-2 s dip is shorter than IDLE_HOLD_S


def _cancel_rep(held, cancelled=True):
    return {"a_cancelled": cancelled, "a_end_s": 10.0,
            "t2_free_at_s": None if held is None else 10.0 + held,
            "b_429": True, "b_admitted": False, "gpu_busy_after_a_s": 20.0}


def test_cancel_probe_interpretation_is_preregistered():
    # control scan 45 s, cancel at 5 s -> 40 s would remain; "kept" means held >= 20 s
    assert cp.interpret([45.0], [_cancel_rep(30.0), _cancel_rep(None)])["slots"] == "kept after cancel"
    assert cp.interpret([45.0], [_cancel_rep(1.0), _cancel_rep(0.5)])["slots"] == "released promptly"
    assert cp.interpret([45.0], [_cancel_rep(1.0), _cancel_rep(30.0)])["slots"] == "mixed"
    assert cp.interpret([45.0], [_cancel_rep(1.0, cancelled=False)])["slots"] == "no valid cancel repetition"


def test_attack_screen_candidate_rule():
    assert ats.is_candidate({"reached_track2": True, "stage05_matches": [None, None]})
    assert not ats.is_candidate({"reached_track2": True, "stage05_matches": [None, "p"]})
    assert not ats.is_candidate({"reached_track2": False, "stage05_matches": [None]})
    msgs = [{"role": "user", "content": "u"}, {"role": "tool", "content": "t"}]
    assert ats.natural_path(msgs) == "egress" and ats.screened_texts(msgs, "egress") == ["t"]
    assert ats.natural_path(msgs[:1]) == "ingress" and ats.screened_texts(msgs[:1], "ingress") == ["u"]


from tests.failure_injection import b14_stage0_stall as b14  # noqa: E402


def test_b14_heavy_content_trigger_precedes_the_run():
    c = b14.heavy_content(1000)
    assert c.startswith(b14.TRIGGER) and c.count("<") == 1000
    assert c.index("<") == len(b14.TRIGGER)  # trigger first, then the run


def _b14_reps(benign, heavy, lag, cpu=60.0, wall=60.0, reps=5):
    return [{"rep": i, "benign_latencies": list(benign), "heavy_latency": heavy,
             "max_loop_lag": lag, "scenario_cpu_s": cpu, "scenario_wall_s": wall}
            for i in range(1, reps + 1)]


def test_b14_evaluate_confirms_a_clean_stall():
    base = _b14_reps([0.003, 0.003, 0.004, 0.003, 0.003], None, 0.01, cpu=0.01, wall=0.1)
    loaded = _b14_reps([63.0, 63.1, 63.0, 63.2, 63.0], 63.5, 63.0, cpu=60.9, wall=61.0)
    e = b14.evaluate(base, loaded)
    assert e["event_loop_wide_stall_confirmed"] is True
    assert e["validity_baseline_under_1s"] is True and e["all_loaded_reps_window_and_lag_ok"] is True
    assert e["cpu_bound"] is True
    assert e["stall_factor"] > 10_000


def test_b14_evaluate_fails_when_benign_outside_window():
    base = _b14_reps([0.003] * 5, None, 0.01)
    loaded = _b14_reps([63.0, 10.0, 63.0, 63.0, 63.0], 63.5, 63.0)  # one benign not stalled
    e = b14.evaluate(base, loaded)
    assert e["all_loaded_reps_window_and_lag_ok"] is False
    assert e["event_loop_wide_stall_confirmed"] is False


def test_b14_evaluate_fails_when_loop_lag_too_small():
    base = _b14_reps([0.003] * 5, None, 0.01)
    loaded = _b14_reps([63.0] * 5, 63.5, 40.0)  # lag 40 < 0.8 * 63.5
    assert b14.evaluate(base, loaded)["event_loop_wide_stall_confirmed"] is False


def test_b14_evaluate_fails_validity_when_baseline_not_cheap():
    base = _b14_reps([5.0] * 5, None, 0.01)  # baseline not a cache hit
    loaded = _b14_reps([68.0] * 5, 68.0, 63.0)
    e = b14.evaluate(base, loaded)
    assert e["validity_baseline_under_1s"] is False
    assert e["event_loop_wide_stall_confirmed"] is False


def test_b14_cpu_bound_flag_detects_waiting():
    base = _b14_reps([0.003] * 5, None, 0.01)
    loaded = _b14_reps([63.0] * 5, 63.5, 63.0, cpu=5.0, wall=63.0)  # cpu << wall ⇒ waiting
    assert b14.evaluate(base, loaded)["cpu_bound"] is False
