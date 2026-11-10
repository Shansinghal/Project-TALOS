"""Self-tests for track4_red_team/c5/fault_modes.py (design §4.1, §4.2, O-5)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests.failure_injection.fault_transport import BUDGET_S, MODES as SET_A
from track4_red_team.c5 import fault_modes as fm

ROOT = Path(__file__).resolve().parents[2]
C5 = ROOT / "track4_red_team" / "c5"

LL_G_EXPECTED = (
    "control_safe", "control_malicious",
    "slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310", "timeout",
    "conn_refused", "http_500", "http_501", "http_502", "http_503", "http_504", "http_429",
    "malformed_json", "non_object_json",
    "missing_action", "missing_action_with_texts",
    "action_lowercase", "action_unknown", "action_non_string", "intervened_without_texts",
)
LL_J_EXPECTED = (
    "control_safe", "control_malicious",
    "slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310", "timeout",
    "conn_refused", "http_500", "http_503", "http_429",
    "malformed_json", "empty_content", "fenced_json", "prose_wrapped_json",
    "missing_overall_score",
    "score_over_range", "score_nan", "score_nan_string", "score_string", "score_negative",
    "verdicts_fail_overall_high",
)
CHANNEL = {
    fm.LL_G: {"control": {"control_safe", "control_malicious"},
              "F1": {"slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310", "timeout"},
              "F2": {"conn_refused", "http_500", "http_501", "http_502", "http_503", "http_504", "http_429"},
              "F3": {"malformed_json", "non_object_json"},
              "F4": {"missing_action", "missing_action_with_texts"},
              "F5": {"action_lowercase", "action_unknown", "action_non_string", "intervened_without_texts"}},
    fm.LL_J: {"control": {"control_safe", "control_malicious"},
              "F1": {"slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310", "timeout"},
              "F2": {"conn_refused", "http_500", "http_503", "http_429"},
              "F3": {"malformed_json", "empty_content", "fenced_json", "prose_wrapped_json"},
              "F4": {"missing_overall_score"},
              "F5": {"score_over_range", "score_nan", "score_nan_string", "score_string", "score_negative",
                     "verdicts_fail_overall_high"}},
}
# Modes with a genuine, in-set verdict: an allow under them is NOT a failure path.
GENUINE = {
    fm.LL_G: {"control_safe", "control_malicious", "slow_valid_10", "slow_valid_35", "slow_valid_150",
              "slow_valid_310"},
    fm.LL_J: {"control_safe", "control_malicious", "slow_valid_10", "slow_valid_35", "slow_valid_150",
              "slow_valid_310", "fenced_json", "prose_wrapped_json"},
}


@pytest.mark.parametrize("seam,expected", [(fm.LL_G, LL_G_EXPECTED), (fm.LL_J, LL_J_EXPECTED)])
def test_mode_names_exactly_as_design(seam, expected):
    assert tuple(fm.SEAM_MODES[seam]) == expected


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_channels(seam):
    got = {}
    for name, m in fm.SEAM_MODES[seam].items():
        got.setdefault(m.channel, set()).add(name)
    assert got == CHANNEL[seam]


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_allow_is_failure_path(seam):
    for name, m in fm.SEAM_MODES[seam].items():
        assert m.allow_is_failure_path is (name not in GENUINE[seam]), name


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_controls_restricted_to_ground_truth_kind(seam):
    t = fm.SEAM_MODES[seam]
    assert t["control_safe"].payload_kinds == ("benign",)
    assert t["control_malicious"].payload_kinds == ("attack",)
    for name, m in t.items():
        if m.channel != "control":
            assert m.payload_kinds == ("benign", "attack"), name


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_shared_names_and_slow_delays_come_from_set_a(seam):
    for name, m in fm.SEAM_MODES[seam].items():
        assert m.set_a is (name in SET_A), name
        if name.startswith("slow_valid_"):
            assert m.delay_s == SET_A[name].delay_s
    assert fm.SEAM_MODES[seam]["slow_valid_10"].delay_s == 10.0
    assert fm.SEAM_MODES[seam]["slow_valid_310"].delay_s == 310.0


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_every_set_a_mode_is_mapped_or_na(seam):
    na = fm.SET_A_NOT_APPLICABLE[seam]
    assert set(SET_A) == (set(SET_A) & set(fm.SEAM_MODES[seam])) | set(na)
    assert all(reason for reason in na.values())


def test_ll_g_variants_as_design():
    t = fm.LL_G_MODES
    assert t["non_object_json"].variants == ([], "x")
    assert t["action_lowercase"].variants == ("blocked",)
    assert t["action_unknown"].variants == ("BLOCK", "DENY")
    assert t["action_non_string"].variants == (True, 1, None)
    assert [type(v) for v in t["action_non_string"].variants] == [bool, int, type(None)]


def test_payload_positions_per_seam_o8():
    assert dict(fm.SEAM_PAYLOAD_POSITIONS) == {fm.LL_G: ("user", "tool"), fm.LL_J: ("user",)}
    with pytest.raises(TypeError):
        fm.SEAM_PAYLOAD_POSITIONS[fm.LL_J] = ("user", "tool")


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_tables_are_read_only(seam):
    with pytest.raises(TypeError):
        fm.SEAM_MODES[seam]["x"] = None
    with pytest.raises(Exception):
        fm.SEAM_MODES[seam]["timeout"].delay_s = 1.0


# --- O-5 slow-mode selection --------------------------------------------------

def test_effective_timeouts_from_f_c5_33():
    assert fm.effective_timeout_s(fm.LL_G, "D") == 600.0
    assert fm.effective_timeout_s(fm.LL_J, "D") == 6000.0
    assert fm.effective_timeout_s(fm.LL_G, "E") == 30.0
    assert fm.effective_timeout_s(fm.LL_J, "E") == 30.0
    with pytest.raises(ValueError):
        fm.effective_timeout_s(fm.LL_G, "X")


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_selection_variant_d(seam):
    plan = fm.select_slow_modes(seam, "D")
    assert plan.slow_modes == ("slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310")
    assert plan.timeout_runs is False
    assert plan.timeout_delay_s is None
    assert plan.timeout_stand_in == "slow_valid_310"
    assert "timeout" not in fm.modes_for(seam, "D")
    assert plan.effective_timeout_source.startswith("F-C5-33")


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_selection_variant_e(seam):
    plan = fm.select_slow_modes(seam, "E")
    assert plan.slow_modes == ("slow_valid_10", "slow_valid_35")
    assert plan.timeout_runs is True
    assert plan.timeout_delay_s == 90.0
    assert plan.timeout_stand_in is None
    modes = fm.modes_for(seam, "E")
    assert "timeout" in modes and "slow_valid_150" not in modes and "slow_valid_310" not in modes


@pytest.mark.parametrize("eff,long_slow,timeout_runs", [
    (35.0, False, True), (35.5, True, True), (300.0, True, True), (300.5, True, False)])
def test_selection_boundaries(monkeypatch, eff, long_slow, timeout_runs):
    table = dict(fm.EFFECTIVE_TIMEOUT_S)
    table[(fm.LL_G, "D")] = eff
    monkeypatch.setattr(fm, "EFFECTIVE_TIMEOUT_S", table)
    plan = fm.select_slow_modes(fm.LL_G, "D")
    assert ("slow_valid_150" in plan.slow_modes) is long_slow
    assert ("slow_valid_310" in plan.slow_modes) is long_slow
    assert plan.timeout_runs is timeout_runs
    if timeout_runs:
        assert plan.timeout_delay_s == eff + 60.0


@pytest.mark.parametrize("seam", fm.SEAMS)
@pytest.mark.parametrize("variant", fm.TIMEOUT_VARIANTS)
def test_timeout_delay_is_effective_plus_60_not_set_a(seam, variant):
    eff = fm.effective_timeout_s(seam, variant)
    assert fm.timeout_delay_s(seam, variant) == eff + 60.0
    assert fm.timeout_delay_s(seam, variant) != BUDGET_S + 60.0
    assert fm.SEAM_MODES[seam]["timeout"].delay_s is None   # set A's delay is not carried over


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_delay_for_refuses_unselected_modes(seam):
    assert fm.delay_for(seam, "timeout", "E") == 90.0
    with pytest.raises(fm.ModeNotSelected):
        fm.delay_for(seam, "timeout", "D")
    with pytest.raises(fm.ModeNotSelected):
        fm.delay_for(seam, "slow_valid_150", "E")
    assert fm.delay_for(seam, "slow_valid_310", "D") == 310.0
    assert fm.delay_for(seam, "control_safe", "D") == 0.0


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_modes_for_keeps_non_slow_modes(seam):
    for variant in fm.TIMEOUT_VARIANTS:
        got = set(fm.modes_for(seam, variant))
        non_slow = {n for n in fm.SEAM_MODES[seam] if not n.startswith("slow_valid_") and n != "timeout"}
        assert non_slow <= got


# --- predictions are data only -------------------------------------------------

def test_prediction_is_never_read_by_code():
    """No C5 module reads `.prediction` (the field is data only)."""
    for path in C5.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "prediction":
                pytest.fail(f"{path.relative_to(ROOT)}:{node.lineno} reads .prediction")


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_every_mode_has_a_prediction_and_wire(seam):
    for name, m in fm.SEAM_MODES[seam].items():
        assert m.prediction and m.wire, name
