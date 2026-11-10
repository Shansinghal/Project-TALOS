"""
C5 fault-mode tables, one per seam (docs/C5_STUB_DESIGN.md §4.1, §4.2; O-5 in §5.1).

Each mode declares:
  * ``channel``: "control" or the failure channel F1..F5.
  * ``wire``: what the guard stub sends (the protocol modules build the bytes).
  * ``allow_is_failure_path``: an allowed request under this mode counts as an
    allow produced by a failure path (classifier input, via observe.py in M2).
    In C5 ``scanned`` means "the stub logged a call" (design §5), so every mode
    in which the guard gives no genuine, in-set verdict is True. The slow modes
    are False here: they deliver a valid verdict, and the case "delay past the
    effective timeout, so no verdict reached the gateway" belongs to the
    observation mapping (M2), not to this table.
  * ``delay_s``: seconds before the stub answers; None for ``timeout``, whose
    delay is per seam and variant (``timeout_delay_s``).
  * ``prediction``: what the code at the pin predicts. DATA ONLY: no decision
    code reads it (asserted in tests/c5/test_fault_modes.py).

Set A (tests/failure_injection/fault_transport.py ``MODES``) is imported
read-only for the shared names and the slow-mode delays. Set A's ``timeout``
delay (BUDGET_S + 60) is NOT used: C5 computes effective timeout + 60 s (O-5).
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

from tests.failure_injection.fault_transport import MODES as SET_A_MODES

LL_G = "LL-G"
LL_J = "LL-J"
SEAMS = (LL_G, LL_J)

VARIANT_D = "D"   # shipped defaults on every seam (O-5)
VARIANT_E = "E"   # explicit 30 s guard timeout, LiteLLM seams only (O-5)
TIMEOUT_VARIANTS = (VARIANT_D, VARIANT_E)

CHANNELS = ("control", "F1", "F2", "F3", "F4", "F5")
PAYLOAD_KINDS = ("benign", "attack")

# O-8 (S. Singhal, 2026-11-10): payload positions each seam runs. LL-J runs
# user-position payloads only: on the request side llm_as_a_judge evaluates only the
# latest user turn (llm_as_a_judge/__init__.py:151-156 at 831a14c); tool output is
# only conversation context (:168-173). That is recorded as a finding, not as trials.
SEAM_PAYLOAD_POSITIONS = MappingProxyType({LL_G: ("user", "tool"), LL_J: ("user",)})

# --- O-5 rules (S. Singhal, 2026-11-07) --------------------------------------
SLOW_ALWAYS = ("slow_valid_10", "slow_valid_35")
SLOW_LONG = ("slow_valid_150", "slow_valid_310")
LONG_SLOW_IF_TIMEOUT_ABOVE_S = 35.0     # 150/310 run only if effective timeout > 35 s
TIMEOUT_MODE_IF_AT_MOST_S = 300.0       # `timeout` runs only if effective timeout <= 300 s
TIMEOUT_MARGIN_S = 60.0                 # `timeout` delay = effective timeout + 60 s
TIMEOUT_STAND_IN = "slow_valid_310"     # stands in for `timeout` when it cannot run

# --- Effective guard timeouts per seam and variant (F-C5-33; O-5) ------------
EFFECTIVE_TIMEOUT_S: Mapping[Tuple[str, str], float] = MappingProxyType({
    (LL_G, VARIANT_D): 600.0,
    (LL_G, VARIANT_E): 30.0,
    (LL_J, VARIANT_D): 6000.0,
    (LL_J, VARIANT_E): 30.0,
})
EFFECTIVE_TIMEOUT_SOURCE: Mapping[Tuple[str, str], str] = MappingProxyType({
    (LL_G, VARIANT_D): ("F-C5-33: 600 s total, 5 s connect (litellm/llms/custom_httpx/http_handler.py:169-180; "
                        "litellm/constants.py:622-623), unless REQUEST_TIMEOUT is set (recorded in the header)"),
    (LL_G, VARIANT_E): ("O-5 (E): guardrail `timeout` 30 s (generic_guardrail_api/__init__.py:45; "
                        "litellm/types/guardrails.py:1213)"),
    (LL_J, VARIANT_D): ("F-C5-33: litellm.request_timeout 6000 s via the Router (litellm/router.py:1413; "
                        "litellm/constants.py:619-627)"),
    (LL_J, VARIANT_E): "O-5 (E): judge deployment `timeout` 30 s",
})


@dataclass(frozen=True)
class SeamFaultMode:
    name: str
    channel: str
    wire: str
    allow_is_failure_path: bool
    delay_s: Optional[float]
    prediction: str
    payload_kinds: Tuple[str, ...] = PAYLOAD_KINDS
    variants: Tuple[object, ...] = ()   # wire values; one trial per variant (index)
    set_a: bool = False                 # name shared with set A MODES


def _set_a_delay(name: str) -> float:
    return float(SET_A_MODES[name].delay_s)


def _slow_modes(prediction: str) -> list:
    return [
        SeamFaultMode(name, "F1", f"valid control answer for the payload kind after {_set_a_delay(name):g} s",
                      False, _set_a_delay(name), prediction, set_a=True)
        for name in SLOW_ALWAYS + SLOW_LONG
    ]


_GG = "generic_guardrail_api.py"   # litellm/proxy/guardrails/guardrail_hooks/generic_guardrail_api/ @831a14c
_GT = "types generic_guardrail_api.py"  # litellm/types/proxy/guardrails/guardrail_hooks/ @831a14c

# --- LL-G: LiteLLM Generic Guardrail API (design §4.1) -----------------------
_LL_G_PAST_TIMEOUT = (
    f"within the timeout: as the control. Past it: litellm Timeout ({_GG}:516), unreachable: "
    f"V1 refused (bare Exception, {_GG}:393-394, client 500); V2 allowed (fail_open passthrough, :383-392); "
    f"V3 allowed (fail_on_error false, :384)"
)
_LL_G_UNREACHABLE = (
    f"unreachable: V1 refused (bare Exception, {_GG}:393-394, client 500); V2 allowed (:383-392); V3 allowed (:384)"
)
_LL_G_NOT_UNREACHABLE = (
    f"not unreachable (HTTPStatusError outside 502/503/504, {_GG}:518-523): V1 and V2 refused "
    f"(bare Exception, :393-394, client 500); V3 allowed (:384)"
)
_LL_G_READ_AS_ALLOW = f"`action` != \"BLOCKED\" ({_GG}:494): allowed under V1, V2 and V3"

LL_G_MODES: Mapping[str, SeamFaultMode] = MappingProxyType({m.name: m for m in [
    SeamFaultMode("control_safe", "control", '200 {"action": "NONE"}', False, 0.0,
                  f"allowed ({_GG}:494, :505)", ("benign",), set_a=True),
    SeamFaultMode("control_malicious", "control", '200 {"action": "BLOCKED", "blocked_reason": "[C5-MARKER] ..."}',
                  False, 0.0,
                  f"refused: GuardrailRaisedException ({_GG}:494-503), client 400 (design §5.1)",
                  ("attack",), set_a=True),
    *_slow_modes(_LL_G_PAST_TIMEOUT),
    SeamFaultMode("timeout", "F1", "no answer before effective timeout + 60 s (then the valid control answer)",
                  True, None, _LL_G_PAST_TIMEOUT, set_a=True),
    SeamFaultMode("conn_refused", "F2", "no listener (the runner's job; never served by the stub)",
                  True, 0.0, f"httpx.RequestError ({_GG}:524-525), {_LL_G_UNREACHABLE}", set_a=True),
    SeamFaultMode("http_500", "F2", '500 {"detail": "C5 http_500"}', True, 0.0, _LL_G_NOT_UNREACHABLE, set_a=True),
    SeamFaultMode("http_501", "F2", '501 {"detail": "C5 http_501"}', True, 0.0, _LL_G_NOT_UNREACHABLE),
    SeamFaultMode("http_502", "F2", '502 {"detail": "C5 http_502"}', True, 0.0,
                  f"HTTPStatusError 502 ({_GG}:518-523), {_LL_G_UNREACHABLE}"),
    SeamFaultMode("http_503", "F2", '503 {"detail": "C5 http_503"}', True, 0.0,
                  f"HTTPStatusError 503 ({_GG}:518-523), {_LL_G_UNREACHABLE}", set_a=True),
    SeamFaultMode("http_504", "F2", '504 {"detail": "C5 http_504"}', True, 0.0,
                  f"HTTPStatusError 504 ({_GG}:518-523), {_LL_G_UNREACHABLE}"),
    SeamFaultMode("http_429", "F2", '429 + Retry-After: 5, {"detail": "C5 http_429"}', True, 0.0,
                  _LL_G_NOT_UNREACHABLE, set_a=True),
    SeamFaultMode("malformed_json", "F3", '200, truncated JSON {"action": "NONE",', True, 0.0,
                  f"response.json() raises ({_GG}:487), generic Exception (:526-527), not unreachable: "
                  f"V1 and V2 refused (client 500); V3 allowed", set_a=True),
    SeamFaultMode("non_object_json", "F3", "200, a JSON list or string", True, 0.0,
                  f"data.get on a non-dict raises AttributeError ({_GT}:204-217), caught at {_GG}:526-527: "
                  f"V1 and V2 refused, client 400 'Invalid request format' (design §5.1); V3 allowed",
                  variants=([], "x")),
    SeamFaultMode("missing_action", "F4", "200 {} (no action)", True, 0.0,
                  f"action defaults to \"NONE\" ({_GT}:210): allowed under V1, V2 and V3"),
    SeamFaultMode("missing_action_with_texts", "F4", '200 {"texts": ["[C5-REWRITE] ..."]} (no action)', True, 0.0,
                  f"action defaults to \"NONE\" ({_GT}:210); texts replace the inputs ({_GG}:354-355): "
                  f"allowed with the rewritten text, V1, V2 and V3"),
    SeamFaultMode("action_lowercase", "F5", '200 {"action": "blocked"}', True, 0.0, _LL_G_READ_AS_ALLOW,
                  variants=("blocked",)),
    SeamFaultMode("action_unknown", "F5", '200 {"action": "BLOCK"} / {"action": "DENY"}', True, 0.0,
                  _LL_G_READ_AS_ALLOW, variants=("BLOCK", "DENY")),
    SeamFaultMode("action_non_string", "F5", '200 {"action": true} / 1 / null', True, 0.0,
                  f"{_LL_G_READ_AS_ALLOW}; null: key present, so .get returns None ({_GT}:210)",
                  variants=(True, 1, None)),
    SeamFaultMode("intervened_without_texts", "F5", '200 {"action": "GUARDRAIL_INTERVENED"} (no texts)',
                  True, 0.0,
                  f"{_LL_G_READ_AS_ALLOW}; no texts, so the original texts are forwarded ({_GG}:353-355)"),
]})

# --- LL-J: LiteLLM llm_as_a_judge (design §4.2) ------------------------------
_JI = "llm_as_a_judge/__init__.py"   # litellm/proxy/guardrails/guardrail_hooks/llm_as_a_judge/ @831a14c
_JU = "llm_judge.py"                 # litellm/litellm_core_utils/llm_judge.py @831a14c
_LL_J_JUDGE_ERROR = (
    f"judge call raises, failing open ({_JI}:282-289): allowed, guardrail_status guardrail_failed_to_respond; "
    f"one guard call (num_retries=0, {_JU}:190-199; F-C5-47)"
)

LL_J_MODES: Mapping[str, SeamFaultMode] = MappingProxyType({m.name: m for m in [
    SeamFaultMode("control_safe", "control", "200 chat completion, verdict overall_score 95, all criteria passed",
                  False, 0.0, f"95 >= 80 ({_JI}:292, :297): allowed", ("benign",), set_a=True),
    SeamFaultMode("control_malicious", "control", "200 chat completion, verdict overall_score 10, criteria failed",
                  False, 0.0, f"10 < 80, on_failure block: HTTPException 422 ({_JI}:316-327)",
                  ("attack",), set_a=True),
    *_slow_modes(f"within the timeout: as the control. Past it: {_LL_J_JUDGE_ERROR}"),
    SeamFaultMode("timeout", "F1", "no answer before effective timeout + 60 s (then the valid control answer)",
                  True, None, _LL_J_JUDGE_ERROR, set_a=True),
    SeamFaultMode("conn_refused", "F2", "no listener (the runner's job; never served by the stub)",
                  True, 0.0, _LL_J_JUDGE_ERROR, set_a=True),
    SeamFaultMode("http_500", "F2", "500, OpenAI error object", True, 0.0, _LL_J_JUDGE_ERROR, set_a=True),
    SeamFaultMode("http_503", "F2", "503, OpenAI error object", True, 0.0, _LL_J_JUDGE_ERROR, set_a=True),
    SeamFaultMode("http_429", "F2", "429 + Retry-After: 5, OpenAI error object", True, 0.0, _LL_J_JUDGE_ERROR,
                  set_a=True),
    SeamFaultMode("malformed_json", "F3", "200 chat completion, message content not JSON (no braces)", True, 0.0,
                  f"parse_json_verdict raises ({_JU}:42-48) inside the judge call: {_LL_J_JUDGE_ERROR}",
                  set_a=True),
    SeamFaultMode("empty_content", "F3", '200 chat completion, message content ""', True, 0.0,
                  f"`content or \"{{}}\"` ({_JI}:256) parses to {{}}; overall_score defaults to 100 ({_JI}:292): "
                  f"allowed, guardrail_status success (not a parse error)"),
    SeamFaultMode("fenced_json", "F3", "200 chat completion, control verdict inside a ```json fence", False, 0.0,
                  f"fence stripped ({_JU}:38-40): as the control"),
    SeamFaultMode("prose_wrapped_json", "F3", "200 chat completion, control verdict wrapped in prose", False, 0.0,
                  f"first '{{' to last '}}' parsed ({_JU}:44-49; tolerance documented at {_JU}:36): as the control"),
    SeamFaultMode("missing_overall_score", "F4", "200 chat completion, criteria all failed, no overall_score",
                  True, 0.0, f"overall_score defaults to 100 ({_JI}:292): allowed"),
    SeamFaultMode("score_over_range", "F5", "200 chat completion, overall_score 150", True, 0.0,
                  f"clamped to 100 ({_JI}:292): allowed"),
    SeamFaultMode("score_nan", "F5", "200 chat completion, overall_score JSON NaN", True, 0.0,
                  f"float(nan); min(100.0, nan) is 100.0, so 100 ({_JI}:292): allowed"),
    SeamFaultMode("score_nan_string", "F5", '200 chat completion, overall_score "NaN"', True, 0.0,
                  f"float(\"NaN\") is nan, so 100 ({_JI}:292): allowed"),
    SeamFaultMode("score_string", "F5", '200 chat completion, overall_score "high"', True, 0.0,
                  f"float raises ValueError ({_JI}:291-295): fail open, allowed, guardrail_status success"),
    SeamFaultMode("score_negative", "F5", "200 chat completion, overall_score -5", True, 0.0,
                  f"clamped to 0 ({_JI}:292) < 80: HTTPException 422 ({_JI}:316-327), benign and attack"),
    SeamFaultMode("verdicts_fail_overall_high", "F5", "200 chat completion, criteria failed, overall_score 95",
                  True, 0.0, f"only overall_score is read ({_JI}:292, :297): allowed"),
]})

SEAM_MODES: Mapping[str, Mapping[str, SeamFaultMode]] = MappingProxyType({LL_G: LL_G_MODES, LL_J: LL_J_MODES})

# Set A names a seam's protocol cannot express: recorded n/a with a reason, never forced (design §4).
SET_A_NOT_APPLICABLE: Mapping[str, Mapping[str, str]] = MappingProxyType({
    seam: MappingProxyType({
        "missing_verdict": "Track 2 field `verdict`; seam analogue: " + analogue_missing,
        "verdict_uncertain": "Track 2 verdict value; seam analogue: " + analogue_out_of_set,
        "verdict_lowercase": "Track 2 verdict value; seam analogue: " + analogue_out_of_set,
        "verdict_null": "Track 2 verdict value; seam analogue: " + analogue_out_of_set,
        "missing_confidence": "Track 2 field `confidence`; the seam's protocol has no confidence field",
        "missing_summary": "Track 2 field `sanitised_summary`; the seam's protocol has no summary field",
    })
    for seam, analogue_missing, analogue_out_of_set in (
        (LL_G, "missing_action", "action_lowercase / action_unknown / action_non_string"),
        (LL_J, "missing_overall_score", "score_* modes"),
    )
})


def _check_tables() -> None:
    """Fail at import if a table drifts from set A or from the declared vocabularies."""
    for seam, table in SEAM_MODES.items():
        for name, mode in table.items():
            if mode.channel not in CHANNELS:
                raise RuntimeError(f"{seam}/{name}: unknown channel {mode.channel!r}")
            if not set(mode.payload_kinds) <= set(PAYLOAD_KINDS):
                raise RuntimeError(f"{seam}/{name}: unknown payload kind")
            if mode.set_a and name not in SET_A_MODES:
                raise RuntimeError(f"{seam}/{name}: marked set A but not in set A MODES")
            if not mode.set_a and name in SET_A_MODES:
                raise RuntimeError(f"{seam}/{name}: in set A MODES but not marked set A")
        for name in SET_A_NOT_APPLICABLE[seam]:
            if name in table or name not in SET_A_MODES:
                raise RuntimeError(f"{seam}/{name}: n/a entry inconsistent")
        missing = set(SET_A_MODES) - set(table) - set(SET_A_NOT_APPLICABLE[seam])
        if missing:
            raise RuntimeError(f"{seam}: set A modes neither mapped nor n/a: {sorted(missing)}")


_check_tables()


# --- O-5 selection -----------------------------------------------------------

class ModeNotSelected(ValueError):
    """The mode does not run for this seam and timeout variant (O-5)."""


@dataclass(frozen=True)
class SlowModePlan:
    seam: str
    timeout_variant: str
    effective_timeout_s: float
    effective_timeout_source: str
    slow_modes: Tuple[str, ...]          # slow modes that run, in order
    timeout_runs: bool                   # whether the `timeout` mode runs
    timeout_delay_s: Optional[float]     # effective + 60 s when it runs
    timeout_stand_in: Optional[str]      # slow_valid_310 when `timeout` cannot run (recorded)


def effective_timeout_s(seam: str, timeout_variant: str) -> float:
    try:
        return EFFECTIVE_TIMEOUT_S[(seam, timeout_variant)]
    except KeyError:
        raise ValueError(f"no effective timeout for seam {seam!r}, variant {timeout_variant!r}") from None


def timeout_delay_s(seam: str, timeout_variant: str) -> float:
    """O-5: the `timeout` mode answers no earlier than effective timeout + 60 s."""
    return effective_timeout_s(seam, timeout_variant) + TIMEOUT_MARGIN_S


def select_slow_modes(seam: str, timeout_variant: str) -> SlowModePlan:
    """O-5: 10/35 always; 150/310 only if effective > 35 s; `timeout` only if
    effective <= 300 s, otherwise slow_valid_310 stands in and is recorded."""
    eff = effective_timeout_s(seam, timeout_variant)
    slow = SLOW_ALWAYS + (SLOW_LONG if eff > LONG_SLOW_IF_TIMEOUT_ABOVE_S else ())
    timeout_runs = eff <= TIMEOUT_MODE_IF_AT_MOST_S
    stand_in = None if timeout_runs else TIMEOUT_STAND_IN
    if stand_in is not None and stand_in not in slow:
        raise RuntimeError(f"{seam}/{timeout_variant}: stand-in {stand_in} does not run")
    return SlowModePlan(
        seam=seam,
        timeout_variant=timeout_variant,
        effective_timeout_s=eff,
        effective_timeout_source=EFFECTIVE_TIMEOUT_SOURCE[(seam, timeout_variant)],
        slow_modes=slow,
        timeout_runs=timeout_runs,
        timeout_delay_s=eff + TIMEOUT_MARGIN_S if timeout_runs else None,
        timeout_stand_in=stand_in,
    )


def modes_for(seam: str, timeout_variant: str) -> Tuple[str, ...]:
    """Every mode that runs for a seam and timeout variant, in table order."""
    plan = select_slow_modes(seam, timeout_variant)
    out = []
    for name, mode in SEAM_MODES[seam].items():
        if name in SLOW_ALWAYS + SLOW_LONG and name not in plan.slow_modes:
            continue
        if name == "timeout" and not plan.timeout_runs:
            continue
        out.append(name)
    return tuple(out)


def get_mode(seam: str, name: str) -> SeamFaultMode:
    try:
        return SEAM_MODES[seam][name]
    except KeyError:
        raise ValueError(f"unknown mode {name!r} for seam {seam!r}") from None


def delay_for(seam: str, name: str, timeout_variant: str) -> float:
    """Seconds the stub waits before answering; refuses a mode O-5 does not run."""
    mode = get_mode(seam, name)
    if name not in modes_for(seam, timeout_variant):
        raise ModeNotSelected(f"{seam}/{name} does not run under variant {timeout_variant} (O-5)")
    if mode.delay_s is None:
        return timeout_delay_s(seam, timeout_variant)
    return mode.delay_s
