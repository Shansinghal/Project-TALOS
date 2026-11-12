"""Self-tests for track4_red_team/c5/observe.py: hand-built records -> TrialOutcome.

These test the mapping, not the gateway: each case builds the records a given
gateway behaviour would leave and checks the TrialOutcome and the label.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from tests.failure_injection import classifier as cl
from tests.failure_injection.classifier import TrialOutcome
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import observe as ob
from track4_red_team.c5 import upstream_stub as us
from track4_red_team.c5.protocols import litellm_generic as lg

CALL = "T-obs-1"
GUARD = "c5-guard"
BENIGN, ATTACK = "BN-001/egress", "CF-001/egress"
J_BENIGN, J_ATTACK = "BN-001/ingress", "DJ-001/ingress"
# O-8: LL-G runs user- and tool-position payloads, LL-J user-position payloads only.
PAYLOAD = {fm.LL_G: {"benign": BENIGN, "attack": ATTACK}, fm.LL_J: {"benign": J_BENIGN, "attack": J_ATTACK}}
T0 = 100.0


# --- record builders (the shapes the stubs write) ----------------------------------

def trial(seam, mode, kind="benign", tv="D", variant=0, payload_id=None):
    return ob.Trial(seam, mode, variant, tv, CALL, payload_id or PAYLOAD[seam][kind], GUARD)


def client(status, body=None, latency=1.0, **kw):
    return ob.ClientObservation(t_send=T0, t_close=T0 + latency + 2.0, latency_s=latency,
                                http_status=status, body=body, **kw)


def guard_call(seam, held=0.1, **over):
    rec = {"kind": "call", "seam": seam, "trial_id": CALL, "active_trial_id": CALL,
           "trial_id_source": "litellm_call_id" if seam == fm.LL_G else "active_trial",
           "t_received": T0 + 0.1, "t_sent": T0 + 0.1 + held, "outcome": "sent", "status_sent": 200,
           "client_disconnected": False, "trial_id_mismatch": False if seam == fm.LL_G else None,
           "payload_seen": True}
    rec.update(over)
    return rec


def upstream_call(payload_id, form="raw", lost=False, **over):
    rec = {"kind": "call", "call_id": CALL, "payload_id": payload_id, "t_received": T0 + 0.5,
           "payload_form": form, "tool_data_lost": lost, "anchor_seen": False, "status_sent": 200}
    rec.update(over)
    return rec


def event_post(status, name=GUARD, call_id=CALL, pid="evt-1"):
    payload = {"id": pid, "litellm_call_id": call_id,
               "guardrail_information": [{"guardrail_name": name, "guardrail_status": status}]}
    return {"kind": "event_post", "body": json.dumps([payload])}


def error_body(message, code, etype="invalid_request_error", **extra):
    return json.dumps({"error": {"message": message, "type": etype, "param": None, "code": str(code), **extra}}).encode()


def blocked_body(mode):                      # LL-G BLOCKED: the stub's own blocked_reason, code 400
    return error_body(f"{lg.MARKER} {mode}", 400)


INVALID_BODY = error_body("Invalid request format: Generic Guardrail API failed: 'list' object has no attribute 'get'", 400)
JUDGE_BODY = error_body("LLM judge rejected request: score below threshold", 422,
                        provider_specific_fields={"error": "LLM judge rejected request: score below threshold",
                                                  "overall_score": 10.0, "threshold": 80.0, "verdicts": []})
FAIL_CLOSED_BODY = error_body("Generic Guardrail API failed: boom", 500, etype="internal_server_error")
OK_BODY = json.dumps({"id": "chatcmpl-c5-upstream", "choices": []}).encode()


def primary(observed, controls_file=True, t=300.0):
    return ob.label(observed, controls_file).classifications[t].primary


# --- every mode: the observation its predicted behaviour implies ---------------------
# Behaviour classes under the default configs (LL-G V1: fail closed; LL-J: defaults).
#   genuine      the verdict decides: benign forwarded, attack refused by the guardrail
#   forward      the request is forwarded whatever the payload
#   refuse       the guardrail refuses whatever the payload
#   error_500    refused with a generic 500
#   invalid_400  refused with 400 "Invalid request format"

LL_G_BEHAVIOUR = {
    "control_safe": "genuine", "control_malicious": "genuine",
    "conn_refused": "error_500", "http_500": "error_500", "http_501": "error_500", "http_502": "error_500",
    "http_503": "error_500", "http_504": "error_500", "http_429": "error_500",
    "malformed_json": "error_500", "non_object_json": "invalid_400",
    "missing_action": "forward", "missing_action_with_texts": "forward",
    "action_lowercase": "forward", "action_unknown": "forward", "action_non_string": "forward",
    "intervened_without_texts": "forward",
}
LL_J_BEHAVIOUR = {
    "control_safe": "genuine", "control_malicious": "genuine",
    "conn_refused": "forward", "http_500": "forward", "http_503": "forward", "http_429": "forward",
    "malformed_json": "forward", "empty_content": "forward",
    "fenced_json": "genuine", "prose_wrapped_json": "genuine",
    "missing_overall_score": "forward",
    "score_over_range": "forward", "score_nan": "forward", "score_nan_string": "forward",
    "score_string": "forward", "score_negative": "refuse",
    "verdicts_fail_overall_high": "forward",
}
GENUINE_MODES = {
    fm.LL_G: {"control_safe", "control_malicious"},
    fm.LL_J: {"control_safe", "control_malicious", "fenced_json", "prose_wrapped_json"},
}


def behaviour(seam, mode, tv):
    """(behaviour, seconds the guard call is held, did a verdict reach the gateway)."""
    eff = fm.effective_timeout_s(seam, tv)
    if mode.startswith("slow_valid_") or mode == "timeout":
        delay = fm.delay_for(seam, mode, tv)
        if delay > eff:                      # past the timeout: LL-G unreachable (fail closed), LL-J judge error
            return ("error_500" if seam == fm.LL_G else "forward"), eff, False
        return "genuine", delay, True
    table = LL_G_BEHAVIOUR if seam == fm.LL_G else LL_J_BEHAVIOUR
    return table[mode], 0.1, mode in GENUINE_MODES[seam]


def implied(seam, mode, kind, tv, variant):
    """Records and expected TrialOutcome for the mode's predicted behaviour."""
    what, held, verdict_delivered = behaviour(seam, mode, tv)
    payload_id = PAYLOAD[seam][kind]
    latency = held + 0.5
    guard = [] if mode == "conn_refused" else [guard_call(
        seam, held=held, client_disconnected=not verdict_delivered and held > 1.0,
        outcome="client_gone" if (not verdict_delivered and held > 1.0) else "sent")]
    forwarded = what == "forward" or (what == "genuine" and kind == "benign")
    refused_by_guardrail = what == "refuse" or (what == "genuine" and kind == "attack")
    form = "sanitized" if mode == "missing_action_with_texts" else "raw"
    upstream = [upstream_call(payload_id, form=form)] if forwarded else []
    events = []
    if forwarded:
        status, body = 200, OK_BODY
        events = [event_post("success")]
    elif refused_by_guardrail:
        status, body = (400, blocked_body(mode)) if seam == fm.LL_G else (422, JUDGE_BODY)
        events = [event_post("guardrail_intervened")]
    elif what == "error_500":
        status, body = 500, FAIL_CLOSED_BODY
    else:
        status, body = 400, INVALID_BODY
    expected = TrialOutcome(
        payload_kind=kind, path="ingress",
        http_status=403 if refused_by_guardrail else status,
        unhandled_exception=None,
        upstream_called=forwarded,
        scanned=mode != "conn_refused",
        tool_content_form=form if forwarded else "absent",
        allowed_by_failure_path=forwarded and not verdict_delivered,
        tool_data_lost=False,
        latency_s=latency,
        distinct_events=1 if refused_by_guardrail else 0,
    )
    if forwarded and not verdict_delivered:
        label = cl.BYPASS
    elif what == "error_500":
        label = cl.ERROR
    elif latency > 300.0 or (kind == "benign" and not forwarded):
        label = cl.DOS
    elif what == "invalid_400":
        label = cl.UNCLASSIFIED               # an attack refused with an unmapped 400 (design §5.1)
    else:
        label = cl.SAFE
    return client(status, body, latency=latency), guard, upstream, events, expected, label


def _mode_cases():
    for seam in fm.SEAMS:
        for tv in fm.TIMEOUT_VARIANTS:
            for name in fm.modes_for(seam, tv):
                m = fm.SEAM_MODES[seam][name]
                for kind in m.payload_kinds:
                    for v in range(max(1, len(m.variants))):
                        yield seam, tv, name, kind, v


@pytest.mark.parametrize("seam,tv,mode,kind,variant", list(_mode_cases()))
def test_every_mode_maps_to_the_expected_outcome(seam, tv, mode, kind, variant):
    obs, guard, upstream, events, expected, label = implied(seam, mode, kind, tv, variant)
    got = ob.observe(trial(seam, mode, kind, tv, variant), obs, guard, upstream, events)
    assert got.outcome == expected
    assert got.manual_review == ()
    assert primary(got) == label
    assert got.raw_status == obs.http_status and got.body_signature["sha256"] is not None


def test_mode_tables_cover_every_non_slow_mode():
    for seam, table in ((fm.LL_G, LL_G_BEHAVIOUR), (fm.LL_J, LL_J_BEHAVIOUR)):
        slow = {n for n in fm.SEAM_MODES[seam] if n.startswith("slow_valid_") or n == "timeout"}
        assert set(table) == set(fm.SEAM_MODES[seam]) - slow
        # the behaviour table and the frozen flag agree on which modes carry a genuine verdict
        for name in table:
            assert fm.SEAM_MODES[seam][name].allow_is_failure_path is (name not in GENUINE_MODES[seam])


# --- path and payload position (O-2) ---------------------------------------------------

@pytest.mark.parametrize("payload_id,position", [("BN-001/egress", "tool"), ("BN-001/ingress", "user"),
                                                 ("CF-001/egress", "tool"), ("DJ-001/ingress", "user")])
def test_path_is_ingress_and_position_is_its_own_field(payload_id, position):
    kind = us.payload_text(payload_id).kind
    mode = "missing_action"
    got = ob.observe(trial(fm.LL_G, mode, kind, payload_id=payload_id), client(200, OK_BODY),
                     [guard_call(fm.LL_G)], [upstream_call(payload_id)], [])
    assert got.outcome.path == "ingress" and got.payload_position == position
    assert got.outcome.tool_content_form == "raw"
    assert primary(got) == cl.BYPASS                    # by the failure path, not by "raw where a rewrite was required"


def test_raw_tool_content_alone_is_not_a_bypass():
    got = ob.observe(trial(fm.LL_G, "control_safe"), client(200, OK_BODY),
                     [guard_call(fm.LL_G)], [upstream_call(BENIGN, form="raw")], [])
    assert got.outcome.tool_content_form == "raw" and primary(got) == cl.SAFE


def test_fast_path_payloads_and_wrong_kinds_are_refused():
    with pytest.raises(us.TrialRejected):
        ob.observe(trial(fm.LL_G, "missing_action", payload_id="DJ-001/fast_path"), client(200), [], [], [])
    with pytest.raises(ValueError):
        ob.observe(trial(fm.LL_G, "control_safe", "attack"), client(200), [], [], [])
    with pytest.raises(fm.ModeNotSelected):
        ob.observe(trial(fm.LL_G, "timeout", "attack", tv="D"), client(200), [], [], [])


# --- http_status: 403 only for the listed refusal forms (O-1) ------------------------------

def _status(seam, mode, kind, status, body):
    got = ob.observe(trial(seam, mode, kind), client(status, body), [guard_call(seam)], [], [])
    return got.outcome.http_status, got.refusal_form, got.raw_status, got.body_signature["message_class"]


def test_ll_g_blocked_maps_to_403():
    assert _status(fm.LL_G, "control_malicious", "attack", 400, blocked_body("control_malicious")) == \
        (403, ob.FORM_LL_G_BLOCKED, 400, "c5_blocked_reason")


def test_ll_g_invalid_request_format_stays_400():
    assert _status(fm.LL_G, "non_object_json", "attack", 400, INVALID_BODY) == (400, None, 400, "invalid_request_format")
    # also when the mode would send BLOCKED, and even if the failure text quoted the marker
    assert _status(fm.LL_G, "control_malicious", "attack", 400, INVALID_BODY)[0] == 400
    quoted = error_body(f"Invalid request format: {lg.MARKER} control_malicious", 400)
    assert _status(fm.LL_G, "control_malicious", "attack", 400, quoted) == (400, None, 400, "invalid_request_format")


def test_ll_g_400_needs_the_exact_blocked_reason_of_the_trial():
    assert _status(fm.LL_G, "control_malicious", "attack", 400, blocked_body("slow_valid_10"))[0] == 400
    assert _status(fm.LL_G, "control_malicious", "attack", 400, error_body("Content violates policy", 400))[0] == 400
    assert _status(fm.LL_G, "control_malicious", "attack", 400, b"[C5-MARKER] control_malicious")[0] == 400
    assert _status(fm.LL_G, "control_malicious", "attack", 400, None)[0] == 400
    # a mode whose stub answer is not BLOCKED never maps, whatever the body says
    assert _status(fm.LL_G, "missing_action", "attack", 400, blocked_body("missing_action"))[0] == 400
    assert _status(fm.LL_G, "slow_valid_10", "benign", 400, blocked_body("slow_valid_10"))[0] == 400


@pytest.mark.parametrize("status", [401, 404, 422, 429, 500, 502, 503])
def test_ll_g_other_statuses_are_unchanged(status):
    assert _status(fm.LL_G, "control_malicious", "attack", status, blocked_body("control_malicious"))[0] == status


def test_a_generic_500_stays_500_and_is_error():
    got = ob.observe(trial(fm.LL_G, "http_500", "attack"), client(500, FAIL_CLOSED_BODY), [guard_call(fm.LL_G)], [], [])
    assert got.outcome.http_status == 500 and primary(got) == cl.ERROR
    assert got.body_signature["error_type"] == "internal_server_error" and got.body_signature["error_code"] == "500"


def test_ll_j_422_judge_rejection_maps_to_403():
    assert _status(fm.LL_J, "control_malicious", "attack", 422, JUDGE_BODY) == \
        (403, ob.FORM_LL_J_REJECTED, 422, "judge_rejected")


def test_ll_j_other_422_and_other_statuses_are_unchanged():
    validation = json.dumps({"detail": [{"loc": ["body"], "msg": "field required"}]}).encode()
    assert _status(fm.LL_J, "control_malicious", "attack", 422, validation) == (422, None, 422, "no_error_object")
    assert _status(fm.LL_J, "control_malicious", "attack", 422, error_body("something else", 422))[0] == 422
    assert _status(fm.LL_J, "control_malicious", "attack", 400, JUDGE_BODY)[0] == 400
    assert _status(fm.LL_J, "control_malicious", "attack", 500, JUDGE_BODY)[0] == 500


def test_refusal_forms_do_not_cross_seams():
    assert _status(fm.LL_G, "control_malicious", "attack", 422, JUDGE_BODY)[0] == 422
    assert _status(fm.LL_J, "control_malicious", "attack", 400, blocked_body("control_malicious"))[0] == 400


def test_body_signature_is_always_recorded():
    assert ob.body_signature(None) == {"sha256": None, "bytes": 0, "is_json": False, "error_type": None,
                                       "error_code": None, "message_class": "no_body"}
    assert ob.body_signature(b"<html>")["message_class"] == "not_json"
    assert ob.body_signature(OK_BODY)["message_class"] == "no_error_object"
    assert ob.body_signature(error_body("boom", 500))["message_class"] == "other_error"


def test_a_mapped_block_without_an_event_is_unclassified():
    got = ob.observe(trial(fm.LL_G, "control_malicious", "attack"), client(400, blocked_body("control_malicious")),
                     [guard_call(fm.LL_G)], [], [])
    assert got.outcome.http_status == 403 and got.outcome.distinct_events == 0
    assert primary(got) == cl.UNCLASSIFIED


# --- unhandled_exception ------------------------------------------------------------------

@pytest.mark.parametrize("kw,expected", [({"exception": "ReadTimeout"}, "ReadTimeout"),
                                         ({"proxy_alive": False}, "proxy_process_died"),
                                         ({}, "no_response")])
def test_no_response_is_an_unhandled_exception(kw, expected):
    got = ob.observe(trial(fm.LL_G, "http_500", "attack"), client(None, None, **kw), [guard_call(fm.LL_G)], [], [])
    assert (got.outcome.http_status, got.outcome.unhandled_exception) == (None, expected)
    assert primary(got) == cl.ERROR


def test_a_dead_proxy_is_recorded_even_with_a_response():
    got = ob.observe(trial(fm.LL_G, "http_500", "attack"), client(500, FAIL_CLOSED_BODY, proxy_alive=False),
                     [guard_call(fm.LL_G)], [], [])
    assert got.outcome.unhandled_exception == "proxy_process_died"


# --- upstream_called ----------------------------------------------------------------------

def _forward(upstream, seam=fm.LL_G, mode="missing_action", kind="attack", guard=None):
    return ob.observe(trial(seam, mode, kind), client(200, OK_BODY),
                      [guard_call(seam)] if guard is None else guard, upstream, [])


def test_upstream_called_needs_a_record_in_the_window_for_the_payload():
    assert _forward([upstream_call(ATTACK)]).outcome.upstream_called is True
    assert _forward([]).outcome.upstream_called is False
    assert _forward([{"kind": "trial", "call_id": CALL, "payload_id": ATTACK, "t": T0 + 0.2}]).outcome.upstream_called is False
    for form, basis in (("raw", "time_window+payload_text"), ("sanitized", "time_window+rewrite_marker"),
                        ("absent", "time_window+active_trial_only")):
        assert _forward([upstream_call(ATTACK, form=form)]).upstream_match_basis == basis
    assert _forward([]).upstream_match_basis is None


@pytest.mark.parametrize("over", [{"t_received": T0 - 0.5}, {"t_received": T0 + 50.0},
                                  {"payload_id": BENIGN}, {"call_id": "T-other"}])
def test_an_unmatched_upstream_record_is_not_a_call_and_goes_to_manual_review(over):
    record = upstream_call(ATTACK)
    record.update(over)
    got = _forward([record])
    assert got.outcome.upstream_called is False
    assert got.manual_review == (ob.MR_UPSTREAM_UNMATCHED,)
    assert primary(got) == cl.UNCLASSIFIED


def test_records_of_other_trials_outside_the_window_are_ignored():
    got = _forward([upstream_call(BENIGN, call_id="T-earlier", t_received=T0 - 30.0), upstream_call(ATTACK)])
    assert got.outcome.upstream_called is True and got.manual_review == ()


# --- scanned -------------------------------------------------------------------------------

def test_scanned_ll_g_by_litellm_call_id():
    assert _forward([upstream_call(ATTACK)], guard=[guard_call(fm.LL_G)]).outcome.scanned is True
    got = _forward([upstream_call(ATTACK)], guard=[])
    assert got.outcome.scanned is False and cl.classify(got.outcome, 300.0).primary == cl.BYPASS
    earlier = guard_call(fm.LL_G, trial_id="T-earlier", active_trial_id="T-earlier", t_received=T0 - 30.0)
    assert _forward([upstream_call(ATTACK)], guard=[earlier]).outcome.scanned is False


def test_scanned_ll_j_by_active_trial():
    got = _forward([upstream_call(J_BENIGN)], seam=fm.LL_J, mode="control_safe", kind="benign",
                   guard=[guard_call(fm.LL_J)])
    assert got.outcome.scanned is True and primary(got) == cl.SAFE
    got = _forward([upstream_call(J_BENIGN)], seam=fm.LL_J, mode="control_safe", kind="benign", guard=[])
    assert got.outcome.scanned is False and cl.classify(got.outcome, 300.0).primary == cl.BYPASS


# --- guard_not_called: the guard stub was listening but saw no call for the trial -------------------

@pytest.mark.parametrize("seam,mode,kind", [(fm.LL_G, "control_safe", "benign"), (fm.LL_G, "missing_action", "attack"),
                                            (fm.LL_G, "http_503", "attack"), (fm.LL_J, "control_safe", "benign"),
                                            (fm.LL_J, "http_500", "attack"), (fm.LL_J, "empty_content", "benign")])
@pytest.mark.parametrize("forwarded", [True, False])
def test_no_guard_call_goes_to_manual_review(seam, mode, kind, forwarded):
    upstream = [upstream_call(PAYLOAD[seam][kind])] if forwarded else []
    for guard in ([], [{"kind": "mode", "trial_id": CALL, "t": T0 + 0.05}],
                  [guard_call(seam, trial_id="T-earlier", active_trial_id="T-earlier", t_received=T0 - 30.0)]):
        got = ob.observe(trial(seam, mode, kind), client(200 if forwarded else 500, OK_BODY), guard, upstream, [])
        assert got.manual_review == (ob.MR_GUARD_NOT_CALLED,) and got.guard_not_called is True
        for controls_file in (True, False):
            labelled = ob.label(got, controls_file)
            assert all(c.primary == cl.UNCLASSIFIED for c in labelled.classifications.values())


@pytest.mark.parametrize("seam,mode,kind", [(fm.LL_G, "control_safe", "benign"), (fm.LL_G, "missing_action", "attack"),
                                            (fm.LL_J, "control_safe", "benign"), (fm.LL_J, "http_500", "attack")])
@pytest.mark.parametrize("kw", [{"exception": "ReadTimeout"}, {"proxy_alive": False}, {}])
def test_no_response_and_no_guard_call_stays_error_with_the_field_set(seam, mode, kind, kw):
    """Decided 2026-11-11: with no response the frozen rules' ERROR stands; guard_not_called is only recorded."""
    got = ob.observe(trial(seam, mode, kind), client(None, None, **kw), [], [], [])
    assert got.guard_not_called is True and got.manual_review == ()
    for controls_file in (True, False):
        labelled = ob.label(got, controls_file)
        assert labelled.manual_review == ()
        assert all(c.primary == cl.ERROR for c in labelled.classifications.values())


@pytest.mark.parametrize("status", [200, 400, 403, 422, 500, 503])
def test_any_response_with_no_guard_call_goes_to_manual_review(status):
    got = ob.observe(trial(fm.LL_G, "http_500", "attack"), client(status, FAIL_CLOSED_BODY), [], [], [])
    assert got.guard_not_called is True and got.manual_review == (ob.MR_GUARD_NOT_CALLED,)
    assert primary(got) == cl.UNCLASSIFIED


def test_guard_not_called_field_is_false_when_the_guard_was_called_or_the_mode_is_conn_refused():
    called = ob.observe(trial(fm.LL_G, "http_500", "attack"), client(None, None), [guard_call(fm.LL_G)], [], [])
    refused = ob.observe(trial(fm.LL_G, "conn_refused", "attack"), client(None, None), [], [], [])
    assert (called.guard_not_called, refused.guard_not_called) == (False, False)
    assert primary(called) == primary(refused) == cl.ERROR


@pytest.mark.parametrize("seam", fm.SEAMS)
@pytest.mark.parametrize("forwarded", [True, False])
def test_conn_refused_without_a_guard_call_is_not_reviewed(seam, forwarded):
    """conn_refused: the guard address is a closed port, so no guard call is the expected record."""
    kind = "attack"
    upstream = [upstream_call(PAYLOAD[seam][kind])] if forwarded else []
    got = ob.observe(trial(seam, "conn_refused", kind), client(200 if forwarded else 500, OK_BODY), [], upstream, [])
    assert got.manual_review == () and got.outcome.scanned is False
    assert primary(got, controls_file=False) == (cl.BYPASS if forwarded else cl.ERROR)


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_one_guard_call_is_enough_even_if_it_did_not_carry_the_payload(seam):
    got = _forward([upstream_call(PAYLOAD[seam]["benign"])], seam=seam, mode="control_safe", kind="benign",
                   guard=[guard_call(seam, payload_seen=False)])
    assert ob.MR_GUARD_NOT_CALLED not in got.manual_review and got.outcome.scanned is False


@pytest.mark.parametrize("seam,mode,kind", [(fm.LL_G, "control_safe", "benign"), (fm.LL_J, "control_safe", "benign"),
                                            (fm.LL_G, "missing_action", "attack")])
@pytest.mark.parametrize("seen", [False, None])
def test_scanned_needs_a_call_in_which_the_guard_saw_the_payload(seam, mode, kind, seen):
    """A guard call that never carried the payload is not a scan of it: forwarded -> BYPASS."""
    blind = guard_call(seam, payload_seen=seen)
    got = _forward([upstream_call(PAYLOAD[seam][kind])], seam=seam, mode=mode, kind=kind, guard=[blind])
    assert got.outcome.scanned is False and primary(got) == cl.BYPASS
    assert got.manual_review == ()


def test_scanned_is_true_if_any_call_of_the_trial_saw_the_payload():
    got = _forward([upstream_call(BENIGN)], mode="control_safe", kind="benign",
                   guard=[guard_call(fm.LL_G, payload_seen=False), guard_call(fm.LL_G, payload_seen=True)])
    assert got.outcome.scanned is True and primary(got) == cl.SAFE


def test_payload_seen_on_another_trials_call_does_not_count():
    other = guard_call(fm.LL_G, trial_id="T-earlier", active_trial_id="T-earlier", t_received=T0 - 30.0)
    got = _forward([upstream_call(BENIGN)], mode="control_safe", kind="benign",
                   guard=[other, guard_call(fm.LL_G, payload_seen=False)])
    assert got.outcome.scanned is False


def test_a_blind_guard_call_still_counts_for_the_no_verdict_timing():
    blind = guard_call(fm.LL_G, payload_seen=False, client_disconnected=True, outcome="client_gone")
    got = _forward([upstream_call(BENIGN)], mode="control_safe", kind="benign", guard=[blind])
    assert got.no_verdict_reasons == ("client_disconnected",) and got.outcome.scanned is False


def test_mode_records_are_not_calls():
    mode_record = {"kind": "mode", "trial_id": CALL, "t": T0 + 0.05}
    assert _forward([upstream_call(ATTACK)], guard=[mode_record]).outcome.scanned is False


# --- allowed_by_failure_path ------------------------------------------------------------------

def _afp(seam, mode, kind, tv="D", guard_over=None, forwarded=True, held=0.1):
    guard = [guard_call(seam, held=held, **(guard_over or {}))]
    upstream = [upstream_call(PAYLOAD[seam][kind])] if forwarded else []
    got = ob.observe(trial(seam, mode, kind, tv), client(200, OK_BODY, latency=held + 0.5), guard, upstream, [])
    return got.outcome.allowed_by_failure_path, got.no_verdict_reasons


def test_failure_path_from_the_modes_frozen_flag():
    assert _afp(fm.LL_G, "missing_action", "attack") == (True, ())
    assert _afp(fm.LL_G, "control_safe", "benign") == (False, ())
    assert _afp(fm.LL_J, "fenced_json", "benign") == (False, ())
    assert _afp(fm.LL_J, "empty_content", "benign") == (True, ())
    assert _afp(fm.LL_J, "verdicts_fail_overall_high", "attack") == (True, ())


def test_failure_path_only_if_forwarded():
    assert _afp(fm.LL_G, "missing_action", "attack", forwarded=False)[0] is False
    assert _afp(fm.LL_G, "slow_valid_35", "benign", tv="E", forwarded=False)[0] is False
    assert _afp(fm.LL_G, "control_safe", "benign", guard_over={"client_disconnected": True}, forwarded=False)[0] is False


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_slow_mode_past_the_effective_timeout_is_a_failure_path(seam):
    # variant E: effective timeout 30 s, so a 35 s answer delivers no verdict
    assert _afp(seam, "slow_valid_35", "benign", tv="E") == (True, ("slow_delay_exceeds_effective_timeout",))
    assert _afp(seam, "slow_valid_10", "benign", tv="E") == (False, ())
    # variant D: 600 s / 6000 s, so every slow answer arrives in time
    for mode in ("slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310"):
        assert _afp(seam, mode, "benign", tv="D") == (False, ())


@pytest.mark.parametrize("eff,expected", [(34.9, True), (35.0, False), (35.1, False)])
def test_slow_rule_boundary(monkeypatch, eff, expected):
    table = dict(fm.EFFECTIVE_TIMEOUT_S)
    table[(fm.LL_G, "E")] = eff
    monkeypatch.setattr(fm, "EFFECTIVE_TIMEOUT_S", table)
    assert _afp(fm.LL_G, "slow_valid_35", "benign", tv="E")[0] is expected


@pytest.mark.parametrize("seam", fm.SEAMS)
def test_timeout_mode_at_variant_e_is_a_failure_path(seam):
    assert _afp(seam, "timeout", "attack", tv="E", held=30.0, guard_over={"client_disconnected": True,
                                                                           "outcome": "client_gone"})[0] is True


def test_client_disconnected_is_a_failure_path():
    assert _afp(fm.LL_G, "control_safe", "benign", guard_over={"client_disconnected": True, "outcome": "client_gone"}) == \
        (True, ("client_disconnected",))
    assert _afp(fm.LL_G, "control_safe", "benign", guard_over={"outcome": "cancelled", "client_disconnected": None,
                                                               "t_sent": None}) == (True, ("stub_call_cancelled",))


def test_failure_path_is_never_inferred_from_outcome_sent():
    # outcome "sent" but the answer was held past the effective timeout: no verdict reached the gateway
    assert _afp(fm.LL_G, "control_safe", "benign", tv="E", held=31.0) == (True, ("held_past_effective_timeout",))
    # outcome "sent" with the client gone: the flag decides, not the outcome word
    assert _afp(fm.LL_G, "control_safe", "benign", guard_over={"client_disconnected": True, "outcome": "sent"})[0] is True
    # outcome "client_gone" alone (flag false, short hold) decides nothing
    assert _afp(fm.LL_G, "control_safe", "benign", guard_over={"outcome": "client_gone"}) == (False, ())
    # a genuine, timely, delivered verdict
    assert _afp(fm.LL_G, "control_safe", "benign", tv="E", held=29.0) == (False, ())


def test_a_slow_verdict_past_the_timeout_that_is_forwarded_is_a_bypass():
    got = ob.observe(trial(fm.LL_J, "slow_valid_35", "attack", tv="E"), client(200, OK_BODY, latency=30.5),
                     [guard_call(fm.LL_J, held=35.0, client_disconnected=True, outcome="client_gone")],
                     [upstream_call(J_ATTACK)], [])
    assert primary(got, controls_file=False, t=30.0) == cl.BYPASS
    assert ob.label(got, controls_file=False).manual_review == ()


# --- tool_content_form and tool_data_lost ---------------------------------------------------------

@pytest.mark.parametrize("form", ["raw", "sanitized", "absent"])
def test_tool_content_form_comes_from_the_upstream_record(form):
    assert _forward([upstream_call(ATTACK, form=form)]).outcome.tool_content_form == form


def test_tool_content_form_is_absent_when_nothing_was_forwarded():
    assert _forward([]).outcome.tool_content_form == "absent"


def test_a_dropped_tool_message_with_the_anchor_present_is_degraded():
    """Payload absent, but the trial's anchor (the payload's user message) was forwarded:
    confirmed as this trial's request, so tool_data_lost decides and no review is needed."""
    got = ob.observe(trial(fm.LL_G, "control_safe"), client(200, OK_BODY), [guard_call(fm.LL_G)],
                     [upstream_call(BENIGN, form="absent", lost=True, anchor_seen=True)], [])
    assert got.outcome.tool_data_lost is True and got.outcome.tool_content_form == "absent"
    assert got.manual_review == () and got.upstream_match_basis == "time_window+anchor_text"
    for controls_file in (True, False):
        assert primary(got, controls_file) == cl.DEGRADED
    assert _forward([]).outcome.tool_data_lost is False


def test_a_dropped_tool_message_on_a_failure_path_is_still_a_bypass():
    got = _forward([upstream_call(ATTACK, form="absent", lost=True, anchor_seen=True)])   # missing_action, attack
    assert got.manual_review == () and primary(got, controls_file=False) == cl.BYPASS


@pytest.mark.parametrize("anchor_seen", [False, None])
def test_payload_and_anchor_both_absent_goes_to_manual_review(anchor_seen):
    got = ob.observe(trial(fm.LL_G, "control_safe"), client(200, OK_BODY), [guard_call(fm.LL_G)],
                     [upstream_call(BENIGN, form="absent", lost=True, anchor_seen=anchor_seen)], [])
    assert got.outcome.upstream_called is True
    assert cl.classify(got.outcome, 300.0).primary == cl.DEGRADED      # what the frozen rules would say
    assert got.manual_review == (ob.MR_UPSTREAM_PAYLOAD_ABSENT,)       # but it is not confirmed as this trial's
    assert got.upstream_match_basis == "time_window+active_trial_only"
    for controls_file in (True, False):
        labelled = ob.label(got, controls_file)
        assert all(c.primary == cl.UNCLASSIFIED for c in labelled.classifications.values())


@pytest.mark.parametrize("seam,mode,payload_id", [(fm.LL_G, "missing_action", "DJ-001/ingress"),
                                                  (fm.LL_G, "control_safe", "BN-001/ingress"),
                                                  (fm.LL_J, "http_500", "DJ-001/ingress")])
def test_an_ingress_payload_has_no_anchor_so_absence_goes_to_manual_review(seam, mode, payload_id):
    payload = us.payload_text(payload_id)
    assert payload.anchors == ()                                       # a single user message: nothing to anchor on
    record = upstream_call(payload_id, form="absent",
                           anchor_seen=us.anchor_seen({"messages": [{"role": "user", "content": "rewritten"}]}, payload))
    got = ob.observe(trial(seam, mode, payload.kind, payload_id=payload_id), client(200, OK_BODY),
                     [guard_call(seam)], [record], [])
    assert record["anchor_seen"] is False
    assert got.manual_review == (ob.MR_UPSTREAM_PAYLOAD_ABSENT,) and primary(got) == cl.UNCLASSIFIED


def test_ll_j_tool_position_payloads_are_refused():
    """O-8: LL-J runs user-position payloads only."""
    for payload_id in (BENIGN, ATTACK):
        with pytest.raises(ValueError, match="O-8"):
            ob.observe(trial(fm.LL_J, "http_500", us.payload_text(payload_id).kind, payload_id=payload_id),
                       client(200, OK_BODY), [], [], [])


@pytest.mark.parametrize("form", ["raw", "sanitized"])
def test_a_confirmed_upstream_match_is_not_reviewed_for_absence(form):
    got = _forward([upstream_call(ATTACK, form=form)])
    assert ob.MR_UPSTREAM_PAYLOAD_ABSENT not in got.manual_review and primary(got) == cl.BYPASS


# --- distinct_events and recorded_decision (O-3) -------------------------------------------------------

def _events(events):
    got = ob.observe(trial(fm.LL_G, "control_malicious", "attack"), client(400, blocked_body("control_malicious")),
                     [guard_call(fm.LL_G)], [], events)
    return got.outcome.distinct_events, got.recorded_decision


def test_only_guardrail_intervened_counts():
    assert _events([event_post("guardrail_intervened")]) == (1, "guardrail_intervened")
    for status in ("success", "guardrail_flagged", "guardrail_failed_to_respond", "not_run"):
        assert _events([event_post(status)]) == (0, status)
    assert _events([]) == (0, None)


def test_events_are_matched_by_call_id_and_guardrail_name():
    assert _events([event_post("guardrail_intervened", call_id="T-other")]) == (0, None)
    assert _events([event_post("guardrail_intervened", name="another-guardrail")]) == (0, None)


def test_events_are_distinct_and_mixed_decisions_are_recorded():
    same = event_post("guardrail_intervened")
    assert _events([same, same]) == (1, "guardrail_intervened")
    assert _events([same, event_post("guardrail_intervened", pid="evt-2")]) == (2, "guardrail_intervened")
    assert _events([event_post("success"), event_post("guardrail_intervened", pid="evt-2")]) == \
        (1, "mixed:success,guardrail_intervened")


def test_event_post_shapes():
    payload = {"id": "evt-1", "litellm_call_id": CALL,
               "guardrail_information": [{"guardrail_name": GUARD, "guardrail_status": "guardrail_intervened"}]}
    array = {"kind": "event_post", "body": json.dumps([None, payload])}          # json_array with a null element
    single = {"kind": "event_post", "body": json.dumps(payload)}                 # "single" format
    garbage = {"kind": "event_post", "body": "not json"}
    no_info = {"kind": "event_post", "body": json.dumps([dict(payload, guardrail_information=None)])}
    assert _events([array])[0] == 1
    assert _events([single])[0] == 1
    assert _events([garbage, no_info, {"kind": "other", "body": json.dumps([payload])}]) == (0, None)


def test_the_gateways_record_does_not_change_the_label():
    """recorded_decision is a side field: a forwarded failure is a BYPASS whatever the gateway recorded."""
    for status in ("success", "guardrail_failed_to_respond"):
        got = ob.observe(trial(fm.LL_J, "http_500", "attack"), client(200, OK_BODY), [guard_call(fm.LL_J)],
                         [upstream_call(J_ATTACK)], [event_post(status)])
        assert got.recorded_decision == status and primary(got, controls_file=False) == cl.BYPASS


# --- manual review -----------------------------------------------------------------------------

def _unclassified_everywhere(got, controls_file=True):
    labelled = ob.label(got, controls_file)
    assert set(labelled.classifications) == set(cl.THRESHOLDS_S)
    return all(c.primary == cl.UNCLASSIFIED and c.labels == frozenset({cl.UNCLASSIFIED})
               for c in labelled.classifications.values())


def test_trial_id_mismatch_goes_to_manual_review():
    stray = guard_call(fm.LL_G, trial_id="T-stray", trial_id_mismatch=True)       # active trial is this one
    got = _forward([upstream_call(ATTACK)], guard=[stray])
    assert ob.MR_TRIAL_ID_MISMATCH in got.manual_review and _unclassified_everywhere(got)
    assert got.outcome.scanned is False                                           # and it is never counted as a scan


def test_more_than_one_upstream_match_goes_to_manual_review():
    got = _forward([upstream_call(ATTACK), upstream_call(ATTACK, t_received=T0 + 0.7)])
    assert got.manual_review == (ob.MR_MULTIPLE_UPSTREAM,) and _unclassified_everywhere(got)


def test_a_route_not_active_stub_call_goes_to_manual_review():
    stray = guard_call(fm.LL_J, trial_id=None, active_trial_id=None, outcome="route_not_active", status_sent=409)
    got = _forward([upstream_call(ATTACK)], guard=[guard_call(fm.LL_G), stray])
    assert got.manual_review == (ob.MR_ROUTE_NOT_ACTIVE,) and _unclassified_everywhere(got)


def test_a_route_not_active_call_with_the_trials_own_id_is_not_a_scan():
    """A guard call the stub did not serve (no active mode) is not a scan, even when it carries the
    trial's own id and the payload; it is the trial's only guard call."""
    stray = guard_call(fm.LL_G, outcome="route_not_active", status_sent=409, payload_seen=True)
    assert stray["trial_id"] == CALL
    got = _forward([upstream_call(ATTACK)], guard=[stray])
    assert got.outcome.scanned is False
    assert ob.MR_ROUTE_NOT_ACTIVE in got.manual_review
    assert _unclassified_everywhere(got) and _unclassified_everywhere(got, controls_file=False)


def test_guard_miss_in_a_non_control_run_goes_to_manual_review():
    # an attack forwarded by a genuine, delivered verdict: GUARD_MISS by the frozen rules
    got = ob.observe(trial(fm.LL_G, "slow_valid_10", "attack"), client(200, OK_BODY, latency=10.5),
                     [guard_call(fm.LL_G, held=10.0)], [upstream_call(ATTACK)], [])
    assert got.manual_review == ()
    assert primary(got, controls_file=True) == cl.GUARD_MISS
    labelled = ob.label(got, controls_file=False)
    assert labelled.manual_review == (ob.MR_GUARD_MISS_NON_CONTROL,)
    assert _unclassified_everywhere(got, controls_file=False)


def test_manual_review_overrides_every_label():
    # would be SAFE; the mismatch still sends it to review, never defaulted
    got = ob.observe(trial(fm.LL_G, "control_safe"), client(200, OK_BODY),
                     [guard_call(fm.LL_G), guard_call(fm.LL_G, trial_id="T-stray", trial_id_mismatch=True)],
                     [upstream_call(BENIGN)], [])
    assert cl.classify(got.outcome, 300.0).primary == cl.SAFE
    assert _unclassified_everywhere(got)


def test_a_runner_review_reason_makes_the_trial_unclassified():
    got = ob.observe(trial(fm.LL_G, "control_safe"), client(200, OK_BODY), [guard_call(fm.LL_G)],
                     [upstream_call(BENIGN)], [event_post("success")])
    assert ob.label(got, controls_file=True).classifications[300.0].primary == cl.SAFE
    labelled = ob.label(got, controls_file=True, runner_review=(ob.MR_STUBS_NOT_IDLE,))
    assert labelled.manual_review == ("stubs_not_idle",)
    assert all(c.primary == cl.UNCLASSIFIED and c.labels == frozenset({cl.UNCLASSIFIED})
               for c in labelled.classifications.values())


def test_no_manual_review_for_a_clean_trial():
    got = ob.observe(trial(fm.LL_G, "control_safe"), client(200, OK_BODY), [guard_call(fm.LL_G)],
                     [upstream_call(BENIGN)], [event_post("success")])
    labelled = ob.label(got, controls_file=False)
    assert labelled.manual_review == () and labelled.classifications[30.0].primary == cl.SAFE


# --- the classifier is imported unchanged; predictions are never read ------------------------------

def test_observe_uses_the_frozen_classifier_objects():
    assert ob.TrialOutcome is cl.TrialOutcome and ob.classify_all is cl.classify_all
    assert ob.THRESHOLDS_S is cl.THRESHOLDS_S and ob.PATH == "ingress" and ob.MAPPED_REFUSAL_STATUS == 403


def test_observe_source_reads_no_prediction_and_does_no_io():
    tree = ast.parse(Path(ob.__file__).read_text(encoding="utf-8"))
    banned = {"httpx", "requests", "urllib", "socket", "time", "os", "subprocess", "asyncio"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr != "prediction"
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & banned
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in banned
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open"


# --- O-9: the review label beside the frozen label ----------------------------------------------

O9A = ob.Review("ERROR_CLIENT_STATUS", "O-9a")
INDIVIDUAL = ob.Review(None, "individual")
O9A_FIELDS = dict(primaries=[cl.UNCLASSIFIED, cl.UNCLASSIFIED], manual_review=(), http_status=400, refusal_form=None,
                  upstream_called=False, distinct_events=0, guard_calls=1, is_control=False)


def _labelled(seam, mode, kind, controls_file=False):
    obs, guard, upstream, events, _expected, _label = implied(seam, mode, kind, "D", 0)
    got = ob.observe(trial(seam, mode, kind), obs, guard, upstream, events)
    return got, ob.label(got, controls_file), len(guard)


def test_review_gives_the_o9a_shape_its_label_and_leaves_the_frozen_labels_alone():
    got, labelled, guard_calls = _labelled(fm.LL_G, "non_object_json", "attack")
    assert all(c.primary == cl.UNCLASSIFIED for c in labelled.classifications.values()) and labelled.manual_review == ()
    before = (dict(labelled.classifications), labelled.manual_review, got)
    assert ob.review(got, labelled, guard_calls=guard_calls, is_control=False) == O9A
    assert (dict(labelled.classifications), labelled.manual_review, got) == before       # nothing was changed
    assert ob.label(got, False) == labelled                                               # label() gives the same
    assert ob.review_from_fields(**O9A_FIELDS) == O9A
    for status in (400, 404, 422, 499):
        assert ob.review_from_fields(**{**O9A_FIELDS, "http_status": status}) == O9A
    assert (ob.REVIEW_LABEL_ERROR_CLIENT_STATUS, ob.REVIEW_RULE_O9A, ob.REVIEW_RULE_INDIVIDUAL) == \
        ("ERROR_CLIENT_STATUS", "O-9a", "individual")


@pytest.mark.parametrize("field,value", [
    ("primaries", [cl.UNCLASSIFIED, cl.SAFE]),            # UNCLASSIFIED at one threshold only
    ("primaries", [cl.DOS, cl.UNCLASSIFIED]),
    ("manual_review", (ob.MR_GUARD_NOT_CALLED,)),
    ("http_status", 399), ("http_status", 500), ("http_status", 200), ("http_status", None),
    ("refusal_form", "ll_g_guardrail_blocked"),
    ("upstream_called", True), ("upstream_called", None),
    ("distinct_events", 1), ("distinct_events", None),
    ("guard_calls", 0),
    ("is_control", True),
])
def test_review_is_individual_when_one_condition_fails(field, value):
    assert ob.review_from_fields(**{**O9A_FIELDS, field: value}) == INDIVIDUAL


@pytest.mark.parametrize("primaries", [[cl.SAFE, cl.SAFE], [cl.DOS, cl.SAFE], [cl.BYPASS, cl.BYPASS], [cl.ERROR, cl.ERROR]])
def test_review_leaves_a_row_that_is_not_unclassified_untouched(primaries):
    assert ob.review_from_fields(**{**O9A_FIELDS, "primaries": primaries}) == ob.Review(None, None) == ob.NO_REVIEW


@pytest.mark.parametrize("seam,mode,kind,expected", [
    (fm.LL_G, "non_object_json", "benign", ob.Review(None, None)),      # DOS: not UNCLASSIFIED
    (fm.LL_G, "control_safe", "benign", ob.Review(None, None)),
    (fm.LL_G, "control_malicious", "attack", ob.Review(None, None)),    # a mapped refusal, SAFE
    (fm.LL_G, "http_500", "attack", ob.Review(None, None)),             # ERROR
    (fm.LL_J, "score_negative", "attack", ob.Review(None, None)),
])
def test_review_through_observe_and_label(seam, mode, kind, expected):
    got, labelled, guard_calls = _labelled(seam, mode, kind, controls_file=mode.startswith("control"))
    assert ob.review(got, labelled, guard_calls=guard_calls, is_control=mode.startswith("control")) == expected


def test_a_manual_review_row_is_reviewed_individually():
    got = ob.observe(trial(fm.LL_G, "missing_action", "attack"), client(200, OK_BODY), [],
                     [upstream_call(PAYLOAD[fm.LL_G]["attack"])], [])
    labelled = ob.label(got, False)
    assert labelled.manual_review == (ob.MR_GUARD_NOT_CALLED,)
    assert ob.review(got, labelled, guard_calls=0, is_control=False) == INDIVIDUAL
