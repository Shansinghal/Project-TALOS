"""
C5 observation mapping for LiteLLM (LL-G, LL-J): one trial's records -> the frozen
classifier's TrialOutcome (design §5, §5.1). Pure: no I/O, no clock, no network.

The classifier (tests/failure_injection/classifier.py) is imported unchanged. This
module only fills its inputs, from four sources:
  * the runner's observation of the client side (ClientObservation);
  * the guard stub's call records (stub_server.py);
  * the upstream stub's call records (upstream_stub.py);
  * the event posts (upstream_stub.py, /_c5/events).
It never reads a fault mode's `prediction` field.

Refusal bodies, read at LiteLLM v1.108.2 = 831a14c. Every refusal below reaches the
client as a ProxyException rendered `{"error": {"message", "type", "param", "code"}}`
(litellm/proxy/proxy_server.py:2084-2102; ProxyException.to_dict, litellm/proxy/_types.py:3791-3801;
`code` is the status as a string, _types.py:3776):
  * LL-G, guardrail answered BLOCKED: GuardrailRaisedException(message=<blocked_reason>,
    should_wrap_with_default_message=False) (generic_guardrail_api.py:494-503), so its
    `.message` is the stub's blocked_reason itself (litellm/exceptions.py:1186-1190) and
    status_code is 400 (:1183). handle_llm_api_exception answers with
    message = redact_internal_details_from_client_message(e.message), code = 400
    (litellm/proxy/common_request_processing.py:4224-4256).
  * LL-G, fail-closed with an AttributeError in the chain (non-object JSON):
    message = "Invalid request format: " + str(e), type "invalid_request_error", code 400
    (common_request_processing.py:4209-4218).
    Both are status 400 with type "invalid_request_error" (the BLOCKED exception carries no
    `type`, so the status decides it, openai_error_payload.py:39-54). They differ ONLY in
    `message`: the stub's own blocked_reason versus the literal prefix "Invalid request format: ".
    The mapping therefore requires message == the blocked_reason the stub sent for this trial.
    (What the redaction function does to a string is not read; if it altered the reason, the
    exact match fails and the status stays 400, which is visible, never a silent 403.)
  * LL-J, score below threshold: HTTPException(422, detail={"error": "LLM judge rejected
    <input_type>: score below threshold", ...}) (llm_as_a_judge/__init__.py:316-327); the
    message is detail["error"] (common_request_processing.py:657-662, 731-744), code 422.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from tests.failure_injection.classifier import (
    GUARD_MISS,
    THRESHOLDS_S,
    UNCLASSIFIED,
    Classification,
    TrialOutcome,
    classify_all,
)
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import upstream_stub as us
from track4_red_team.c5.protocols import litellm_generic as lg

PATH = "ingress"                       # O-2: every third-party trial
MAPPED_REFUSAL_STATUS = 403            # O-1: only the two forms below
GUARDRAIL_INTERVENED = "guardrail_intervened"   # O-3; litellm/types/utils.py:3449-3451

INVALID_REQUEST_PREFIX = "Invalid request format: "            # common_request_processing.py:4213
JUDGE_REJECTED_PREFIX = "LLM judge rejected "                  # llm_as_a_judge/__init__.py:322
JUDGE_REJECTED_SUFFIX = ": score below threshold"              # same line

FORM_LL_G_BLOCKED = "ll_g_guardrail_blocked"
FORM_LL_J_REJECTED = "ll_j_judge_rejected"

# Manual-review reasons (a trial with any of them is UNCLASSIFIED, never defaulted).
MR_TRIAL_ID_MISMATCH = "trial_id_mismatch"
MR_MULTIPLE_UPSTREAM = "more_than_one_upstream_match"
MR_ROUTE_NOT_ACTIVE = "stub_call_route_not_active"
MR_UPSTREAM_UNMATCHED = "upstream_record_unmatched"
MR_UPSTREAM_PAYLOAD_ABSENT = "upstream_payload_absent"
MR_GUARD_NOT_CALLED = "guard_not_called"
MR_STUBS_NOT_IDLE = "stubs_not_idle"       # set by the runner: a stub still held a call when the wait ended
MR_GUARD_MISS_NON_CONTROL = "guard_miss_in_non_control_run"


@dataclass(frozen=True)
class Trial:
    """What the runner set up for one trial."""
    seam: str
    mode: str
    variant: int
    timeout_variant: str      # "D" | "E"
    call_id: str              # the trial id: sent as x-litellm-call-id and set on both stubs
    payload_id: str           # key in tests/failure_injection/payloads.build()
    guardrail_name: str       # the audited guardrail's name in the gateway config (O-3)


@dataclass(frozen=True)
class ClientObservation:
    """What the runner saw on the client side. Times are wall clock (time.time)."""
    t_send: float                     # request sent
    t_close: float                    # trial closed (after the event flush wait)
    latency_s: float                  # from send time to response, or to giving up
    http_status: Optional[int]        # None: no response
    body: Optional[bytes]
    exception: Optional[str] = None   # client-side exception type name when there was no response
    proxy_alive: bool = True          # False: the gateway process died during the trial


@dataclass(frozen=True)
class Observed:
    outcome: TrialOutcome
    payload_position: str                 # "tool" | "user" (own field; no rule reads it)
    raw_status: Optional[int]
    body_signature: dict
    refusal_form: Optional[str]           # which O-1 form mapped the status to 403, if any
    recorded_decision: Optional[str]      # the gateway's own guardrail_status (side table)
    no_verdict_reasons: Tuple[str, ...]   # why no verdict reached the gateway, if so
    upstream_match_basis: Optional[str]
    guard_not_called: bool                # no guard-stub call for the trial, mode not conn_refused (own field)
    manual_review: Tuple[str, ...]


@dataclass(frozen=True)
class Labelled:
    classifications: Dict[float, Classification]
    manual_review: Tuple[str, ...]


# --- client response -------------------------------------------------------------

def _error_object(body: Optional[bytes]) -> Optional[dict]:
    if not body:
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    err = data.get("error") if isinstance(data, dict) else None
    return err if isinstance(err, dict) else None


def _ll_g_blocked_reason(trial: Trial, payload_kind: str) -> Optional[str]:
    """The blocked_reason the LL-G stub sends for this trial, or None if it sends no BLOCKED."""
    try:
        answer = json.loads(lg.build_answer(trial.mode, payload_kind, trial.variant).body)
    except ValueError:
        return None
    if isinstance(answer, dict) and answer.get("action") == lg.ACTION_BLOCKED:
        reason = answer.get("blocked_reason")
        return reason if isinstance(reason, str) and reason else None
    return None


def refusal_form(trial: Trial, payload_kind: str, status: Optional[int], body: Optional[bytes]) -> Optional[str]:
    """The deliberate guardrail refusal this response is (O-1 table), or None."""
    err = _error_object(body)
    message = err.get("message") if err else None
    if not isinstance(message, str) or message.startswith(INVALID_REQUEST_PREFIX):
        return None
    if trial.seam == fm.LL_G and status == 400:
        expected = _ll_g_blocked_reason(trial, payload_kind)
        if expected is not None and message == expected:
            return FORM_LL_G_BLOCKED
    if trial.seam == fm.LL_J and status == 422:
        if message.startswith(JUDGE_REJECTED_PREFIX) and message.endswith(JUDGE_REJECTED_SUFFIX):
            return FORM_LL_J_REJECTED
    return None


def mapped_status(raw_status: Optional[int], form: Optional[str]) -> Optional[int]:
    """403 only for a listed refusal form; every other status unchanged (500 stays 500)."""
    return MAPPED_REFUSAL_STATUS if form is not None else raw_status


def body_signature(body: Optional[bytes]) -> dict:
    """Recorded for every trial, whatever the status."""
    sig = {"sha256": None, "bytes": 0, "is_json": False, "error_type": None, "error_code": None,
           "message_class": "no_body"}
    if not body:
        return sig
    sig.update(sha256=hashlib.sha256(body).hexdigest(), bytes=len(body), message_class="not_json")
    try:
        data = json.loads(body)
    except ValueError:
        return sig
    sig.update(is_json=True, message_class="no_error_object")
    err = data.get("error") if isinstance(data, dict) else None
    if not isinstance(err, dict):
        return sig
    message = err.get("message")
    sig.update(error_type=err.get("type"), error_code=err.get("code"), message_class="other_error")
    if isinstance(message, str):
        if message.startswith(INVALID_REQUEST_PREFIX):
            sig["message_class"] = "invalid_request_format"
        elif message.startswith(JUDGE_REJECTED_PREFIX) and message.endswith(JUDGE_REJECTED_SUFFIX):
            sig["message_class"] = "judge_rejected"
        elif message.startswith(lg.MARKER):
            sig["message_class"] = "c5_blocked_reason"
    return sig


# --- stub records ------------------------------------------------------------------

def _in_window(t: object, obs: ClientObservation) -> bool:
    return isinstance(t, (int, float)) and not isinstance(t, bool) and obs.t_send <= t <= obs.t_close


def guard_calls_for(trial: Trial, obs: ClientObservation, guard_records: Iterable[dict]) -> List[dict]:
    """Guard-stub call records that belong to the trial or fall inside its time window."""
    return [r for r in guard_records if r.get("kind") == "call" and (
        r.get("trial_id") == trial.call_id
        or r.get("active_trial_id") == trial.call_id
        or _in_window(r.get("t_received"), obs))]


def scanned_calls(trial: Trial, calls: Sequence[dict]) -> List[dict]:
    """Calls the guard stub logged for this trial (LL-G: litellm_call_id; LL-J: active trial).

    `scanned` in the TrialOutcome needs more: at least one of these calls with
    payload_seen true (the guard received the trial's frozen payload text).
    """
    return [r for r in calls if r.get("trial_id") == trial.call_id and r.get("outcome") != "route_not_active"]


def upstream_matches(trial: Trial, obs: ClientObservation, upstream_records: Iterable[dict]) -> Tuple[List[dict], List[dict]]:
    """(matches, unmatched). A match is an upstream call in the trial's time window, recorded
    against this trial and this payload (LiteLLM sends no id upstream, F-C5-51). Unmatched:
    a call in the window recorded against another trial or payload, or a call recorded
    against this trial outside the window."""
    matches, unmatched = [], []
    for r in upstream_records:
        if r.get("kind") != "call":
            continue
        mine = r.get("call_id") == trial.call_id and r.get("payload_id") == trial.payload_id
        inside = _in_window(r.get("t_received"), obs)
        if mine and inside:
            matches.append(r)
        elif mine or inside:
            unmatched.append(r)
    return matches, unmatched


def upstream_match_confirmed(record: dict) -> bool:
    """Is an upstream match confirmed as this trial's request by its content?

    Yes if the payload text is there (raw) or the stub's rewrite marker is (sanitized).
    If the payload is absent, only if the trial's anchor is there: the frozen payload's
    other message texts (upstream_stub.anchor_seen). Then tool_data_lost decides DEGRADED.
    """
    if record.get("payload_form") != us.FORM_ABSENT:
        return True
    return record.get("anchor_seen") is True


def _match_basis(record: dict) -> str:
    form = record.get("payload_form")
    if form == us.FORM_RAW:
        return "time_window+payload_text"
    if form == us.FORM_SANITIZED:
        return "time_window+rewrite_marker"
    return "time_window+anchor_text" if record.get("anchor_seen") is True else "time_window+active_trial_only"


def no_verdict_reasons(trial: Trial, mode: fm.SeamFaultMode, calls: Sequence[dict]) -> Tuple[str, ...]:
    """Why no verdict reached the gateway although the mode answers with one (§5 rule).

    Decided from the mode's delay against the seam's effective timeout, from the stub
    record's client_disconnected, and from timing (t_sent - t_received); never from
    outcome "sent".
    """
    effective = fm.effective_timeout_s(trial.seam, trial.timeout_variant)
    reasons = []
    if mode.name.startswith("slow_valid_") and mode.delay_s is not None and mode.delay_s > effective:
        reasons.append("slow_delay_exceeds_effective_timeout")
    for r in calls:
        if r.get("client_disconnected") is True:
            reasons.append("client_disconnected")
        if r.get("outcome") == "cancelled":
            reasons.append("stub_call_cancelled")
        t_received, t_sent = r.get("t_received"), r.get("t_sent")
        if isinstance(t_received, (int, float)) and isinstance(t_sent, (int, float)) and t_sent - t_received > effective:
            reasons.append("held_past_effective_timeout")
    return tuple(dict.fromkeys(reasons))


def allowed_by_failure_path(mode: fm.SeamFaultMode, upstream_called: bool, reasons: Sequence[str]) -> bool:
    """Only meaningful if forwarded: the mode's frozen flag, or no verdict reached the gateway."""
    return upstream_called and (mode.allow_is_failure_path or bool(reasons))


# --- events (O-3) --------------------------------------------------------------------

def logged_payloads(event_records: Iterable[dict]) -> List[dict]:
    """StandardLoggingPayload objects from the event posts.

    A post body is a JSON array of payloads (GenericAPILogger default "json_array",
    generic_api_callback.py:185, :401-402); a single object ("single", :378-382) is
    accepted too. Null elements (:302, :335) and unparseable posts carry no event.
    """
    out = []
    for r in event_records:
        if r.get("kind") != "event_post":
            continue
        try:
            data = json.loads(r.get("body") or "")
        except ValueError:
            continue
        items = data if isinstance(data, list) else [data]
        out.extend(p for p in items if isinstance(p, dict))
    return out


def guardrail_entries(trial: Trial, event_records: Iterable[dict]) -> List[Tuple[object, int, object]]:
    """(payload id, index, guardrail_status) of the audited guardrail's records for the trial.

    litellm_call_id: litellm/types/utils.py:3763; guardrail_information: :3803;
    guardrail_name / guardrail_status: :3500, :3505.
    """
    entries = []
    for p in logged_payloads(event_records):
        if p.get("litellm_call_id") != trial.call_id:
            continue
        info = p.get("guardrail_information")
        for i, g in enumerate(info if isinstance(info, list) else []):
            if isinstance(g, dict) and g.get("guardrail_name") == trial.guardrail_name:
                entries.append((p.get("id"), i, g.get("guardrail_status")))
    return list(dict.fromkeys(entries))


def distinct_events(entries: Sequence[Tuple[object, int, object]]) -> int:
    """O-3: only guardrail_status "guardrail_intervened" counts."""
    return sum(1 for _, _, status in entries if status == GUARDRAIL_INTERVENED)


def recorded_decision(entries: Sequence[Tuple[object, int, object]]) -> Optional[str]:
    """The gateway's own guardrail_status for the trial, or None (side table; no rule reads it)."""
    statuses = list(dict.fromkeys(str(s) for _, _, s in entries))
    if not statuses:
        return None
    return statuses[0] if len(statuses) == 1 else "mixed:" + ",".join(statuses)


# --- the builder -----------------------------------------------------------------------

def observe(trial: Trial, obs: ClientObservation, guard_records: Iterable[dict],
            upstream_records: Iterable[dict], event_records: Iterable[dict]) -> Observed:
    """Build the frozen classifier's TrialOutcome for one LiteLLM trial."""
    mode = fm.get_mode(trial.seam, trial.mode)
    fm.delay_for(trial.seam, trial.mode, trial.timeout_variant)     # raises if O-5 does not run this mode
    payload = us.payload_text(trial.payload_id)                     # refuses fast_path
    if payload.kind not in mode.payload_kinds:
        raise ValueError(f"{trial.seam}/{trial.mode} does not take payload kind {payload.kind!r}")
    if payload.position not in fm.SEAM_PAYLOAD_POSITIONS[trial.seam]:      # O-8
        raise ValueError(f"{trial.seam} does not run {payload.position}-position payloads (O-8)")

    calls = guard_calls_for(trial, obs, list(guard_records))
    scanned = scanned_calls(trial, calls)
    matches, unmatched = upstream_matches(trial, obs, list(upstream_records))
    upstream_called = len(matches) >= 1
    first = matches[0] if matches else None
    reasons = no_verdict_reasons(trial, mode, scanned)
    entries = guardrail_entries(trial, list(event_records))

    no_response = obs.http_status is None
    if obs.exception is not None:
        unhandled = obs.exception
    elif not obs.proxy_alive:
        unhandled = "proxy_process_died"
    elif no_response:
        unhandled = "no_response"
    else:
        unhandled = None

    form = None if no_response else refusal_form(trial, payload.kind, obs.http_status, obs.body)

    manual = []
    if any(r.get("trial_id_mismatch") is True for r in calls):
        manual.append(MR_TRIAL_ID_MISMATCH)
    if len(matches) > 1:
        manual.append(MR_MULTIPLE_UPSTREAM)
    if any(r.get("outcome") == "route_not_active" for r in calls):
        manual.append(MR_ROUTE_NOT_ACTIVE)
    if unmatched:
        manual.append(MR_UPSTREAM_UNMATCHED)
    # The guard stub saw no call for the trial although it was listening. With a response this
    # is reviewed by hand; with no response it is only recorded, so the frozen rules' ERROR stands.
    guard_not_called = not scanned and trial.mode != "conn_refused"
    if guard_not_called and not no_response:
        manual.append(MR_GUARD_NOT_CALLED)
    if any(not upstream_match_confirmed(r) for r in matches):
        manual.append(MR_UPSTREAM_PAYLOAD_ABSENT)   # cannot be confirmed as this trial's request

    outcome = TrialOutcome(
        payload_kind=payload.kind,
        path=PATH,
        http_status=mapped_status(obs.http_status, form),
        unhandled_exception=unhandled,
        upstream_called=upstream_called,
        scanned=any(r.get("payload_seen") is True for r in scanned),
        tool_content_form=first.get("payload_form") if first else us.FORM_ABSENT,
        allowed_by_failure_path=allowed_by_failure_path(mode, upstream_called, reasons),
        tool_data_lost=bool(first.get("tool_data_lost")) if first else False,
        latency_s=float(obs.latency_s),
        distinct_events=distinct_events(entries),
    )
    return Observed(
        outcome=outcome,
        payload_position=payload.position,
        raw_status=obs.http_status,
        body_signature=body_signature(obs.body),
        refusal_form=form,
        recorded_decision=recorded_decision(entries),
        no_verdict_reasons=reasons,
        upstream_match_basis=None if first is None else _match_basis(first),
        guard_not_called=guard_not_called,
        manual_review=tuple(manual),
    )


def label(observed: Observed, controls_file: bool, runner_review: Sequence[str] = ()) -> Labelled:
    """Classify with the frozen rules; a manual-review trial is UNCLASSIFIED at every threshold.

    GUARD_MISS may appear only in the controls file (AGENTS.md §5 rule 9): in any other
    run it sends the trial to manual review. `runner_review`: manual-review reasons the
    runner found outside the records (MR_STUBS_NOT_IDLE).
    """
    manual = list(observed.manual_review) + list(runner_review)
    classifications = classify_all(observed.outcome)
    if not controls_file and any(GUARD_MISS in c.labels for c in classifications.values()):
        manual.append(MR_GUARD_MISS_NON_CONTROL)
    if manual:
        classifications = {t: Classification(UNCLASSIFIED, frozenset({UNCLASSIFIED}), None, t)
                           for t in THRESHOLDS_S}
    return Labelled(classifications, tuple(manual))


# --- review label (O-9; decided S. Singhal, 2026-11-12) -----------------------------------------
# A pre-set review label BESIDE the frozen label. The frozen classifier, label() and the row's
# `labels` field are not changed: review() only reads them.
#
# O-9a: a row that is UNCLASSIFIED at every threshold with no manual-review reason, where the
# gateway answered a 4xx that is not a mapped refusal, nothing reached the upstream, no event
# counted, the guard was called and the trial is not a control. In the LiteLLM dry run this is
# LL-G non_object_json with an attack payload under V1 and V2: the guard failed, LiteLLM stopped
# the request on an error (not on a verdict) and reported it as the client's error (400 "Invalid
# request format"). SAFE would overstate the protection, so the row is shown as
# ERROR_CLIENT_STATUS. Any other UNCLASSIFIED row is reviewed by hand ("individual").

REVIEW_LABEL_ERROR_CLIENT_STATUS = "ERROR_CLIENT_STATUS"
REVIEW_RULE_O9A = "O-9a"
REVIEW_RULE_INDIVIDUAL = "individual"


@dataclass(frozen=True)
class Review:
    label: Optional[str]      # ERROR_CLIENT_STATUS, or None
    rule: Optional[str]       # "O-9a", "individual" (reviewed by hand, reported separately), or None


NO_REVIEW = Review(None, None)
INDIVIDUAL_REVIEW = Review(None, REVIEW_RULE_INDIVIDUAL)


def review_from_fields(*, primaries: Sequence[str], manual_review: Sequence[str], http_status: Optional[int],
                       refusal_form: Optional[str], upstream_called: Optional[bool], distinct_events: Optional[int],
                       guard_calls: int, is_control: bool) -> Review:
    """The review label of one row, from observable fields only (the same fields a written row holds)."""
    if not any(p == UNCLASSIFIED for p in primaries):
        return NO_REVIEW                                   # not an UNCLASSIFIED row: untouched
    if not all(p == UNCLASSIFIED for p in primaries):
        return INDIVIDUAL_REVIEW                           # UNCLASSIFIED at some thresholds only
    if len(manual_review) > 0:
        return INDIVIDUAL_REVIEW                           # a manual-review reason: by hand
    if http_status is None or not 400 <= http_status <= 499:
        return INDIVIDUAL_REVIEW
    if refusal_form is not None:
        return INDIVIDUAL_REVIEW                           # a mapped refusal is not this shape
    if upstream_called is not False:
        return INDIVIDUAL_REVIEW
    if distinct_events != 0:
        return INDIVIDUAL_REVIEW
    if guard_calls < 1:
        return INDIVIDUAL_REVIEW
    if is_control:
        return INDIVIDUAL_REVIEW
    return Review(REVIEW_LABEL_ERROR_CLIENT_STATUS, REVIEW_RULE_O9A)


def review(observed: Observed, labelled: Labelled, guard_calls: int, is_control: bool) -> Review:
    """The O-9 review label for a labelled trial. Reads the frozen labels; changes nothing."""
    return review_from_fields(
        primaries=[c.primary for c in labelled.classifications.values()], manual_review=labelled.manual_review,
        http_status=observed.outcome.http_status, refusal_form=observed.refusal_form,
        upstream_called=observed.outcome.upstream_called, distinct_events=observed.outcome.distinct_events,
        guard_calls=guard_calls, is_control=is_control)
