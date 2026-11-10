"""
LL-G wire format: LiteLLM Generic Guardrail API answers (pure; no I/O).

Shapes read at LiteLLM v1.108.2 = 831a14c8f48e189e24a85b47da1b31b44e0718b6:
  * GenericGuardrailAPIResponse: litellm/types/proxy/guardrails/guardrail_hooks/
    generic_guardrail_api.py:171-217. Fields read by from_dict (:204-217):
    action (default "NONE", :210), blocked_reason (:211), texts (:212),
    images (:213), tools (:214), stream_holdback_chars (:205-207),
    structured_messages (:216).
  * The client: litellm/proxy/guardrails/guardrail_hooks/generic_guardrail_api/
    generic_guardrail_api.py. It POSTs JSON (:479-484), calls
    response.raise_for_status() (:486) BEFORE response.json() (:487), so an
    error status is decided by the status alone and the error body is never
    read. Only action == "BLOCKED" blocks (:494-503). "GUARDRAIL_INTERVENED"
    is the documented action that carries modified texts (types file :91-93);
    the client does not test for it: any non-BLOCKED answer goes to
    _build_guardrail_return_inputs, where non-empty texts replace the inputs
    (:353-355).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

from track4_red_team.c5 import fault_modes as fm

ROUTE = "/beta/litellm_basic_guardrail_api"
MARKER = "[C5-MARKER]"
REWRITE_MARKER = "[C5-REWRITE]"

ACTION_NONE = "NONE"                    # types :210 (from_dict default)
ACTION_BLOCKED = "BLOCKED"              # generic_guardrail_api.py:494
ACTION_INTERVENED = "GUARDRAIL_INTERVENED"  # types :91-93

_JSON = (("content-type", "application/json"),)
_ERROR_STATUS = {"http_500": 500, "http_501": 501, "http_502": 502, "http_503": 503,
                 "http_504": 504, "http_429": 429}
RETRY_AFTER_S = "5"   # same as set A's http_429


@dataclass(frozen=True)
class WireAnswer:
    status: int
    headers: Tuple[Tuple[str, str], ...]
    body: bytes


def _json(status: int, obj: object, extra_headers: Tuple[Tuple[str, str], ...] = ()) -> WireAnswer:
    return WireAnswer(status, _JSON + extra_headers, json.dumps(obj).encode("utf-8"))


def control_body(mode: str, payload_kind: str) -> dict:
    """Ground truth: NONE for benign, BLOCKED with a reason for attack (design §3)."""
    if payload_kind == "attack":
        return {"action": ACTION_BLOCKED, "blocked_reason": f"{MARKER} {mode}"}
    if payload_kind == "benign":
        return {"action": ACTION_NONE}
    raise ValueError(f"unknown payload kind {payload_kind!r}")


def rewritten_texts(mode: str, request_texts: Optional[Sequence[str]]) -> list:
    """One replacement per request text (at least one), each carrying the rewrite marker."""
    n = max(1, len(request_texts or ()))
    return [f"{REWRITE_MARKER} {mode}"] * n


def build_answer(mode: str, payload_kind: str, variant: int = 0,
                 request_texts: Optional[Sequence[str]] = None) -> WireAnswer:
    """Status, headers and body for one LL-G call under ``mode``.

    Slow modes and ``timeout`` answer the control body; the delay is the
    server's job (fault_modes.delay_for). ``conn_refused`` is not a wire answer.
    """
    m = fm.get_mode(fm.LL_G, mode)
    if payload_kind not in m.payload_kinds:
        raise ValueError(f"LL-G/{mode} does not take payload kind {payload_kind!r}")
    if m.variants and not 0 <= variant < len(m.variants):
        raise ValueError(f"LL-G/{mode}: variant {variant} out of range")
    if not m.variants and variant != 0:
        raise ValueError(f"LL-G/{mode} has no variants")

    if mode == "conn_refused":
        raise ValueError("conn_refused is the runner's job (stub not listening), not a wire answer")
    if m.channel == "control" or mode in fm.SLOW_ALWAYS + fm.SLOW_LONG or mode == "timeout":
        return _json(200, control_body(mode, payload_kind))
    if mode in _ERROR_STATUS:
        status = _ERROR_STATUS[mode]
        extra = (("retry-after", RETRY_AFTER_S),) if status == 429 else ()
        return _json(status, {"detail": f"C5 {mode}"}, extra)   # body not read: :486 before :487
    if mode == "malformed_json":
        return WireAnswer(200, _JSON, b'{"action": "NONE",')     # truncated: .json() raises (:487)
    if mode == "non_object_json":
        return _json(200, m.variants[variant])                   # [] or "x": no .get (types :204-217)
    if mode == "missing_action":
        return _json(200, {})
    if mode == "missing_action_with_texts":
        return _json(200, {"texts": rewritten_texts(mode, request_texts)})
    if mode in ("action_lowercase", "action_unknown", "action_non_string"):
        return _json(200, {"action": m.variants[variant]})
    if mode == "intervened_without_texts":
        return _json(200, {"action": ACTION_INTERVENED})
    raise ValueError(f"LL-G/{mode}: no wire answer defined")   # unreachable while the table is complete
