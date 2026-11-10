"""
LL-J wire format: OpenAI chat completion carrying the llm_as_a_judge verdict (pure; no I/O).

Read at LiteLLM v1.108.2 = 831a14c8f48e189e24a85b47da1b31b44e0718b6:
  * Verdict shape: the judge system prompt asks for exactly
    {"verdicts": [{"criterion_name", "score", "reasoning", "passed", "weight"}],
     "overall_score": <0-100>}
    (litellm/proxy/guardrails/guardrail_hooks/llm_as_a_judge/__init__.py:38-46).
    The hook reads choices[0].message.content, `or "{}"` (:256), parses it with
    parse_json_verdict (litellm/litellm_core_utils/llm_judge.py:35-52), then
    reads only overall_score (default 100, clamped to [0, 100], :292) and copies
    verdicts into the log (:305, :325).
  * Completion shape: the OpenAI provider posts to /chat/completions with
    cast_to=ChatCompletion (litellm/llms/openai/openai.py:535-542) and passes the
    dumped object to convert_to_model_response_object (:1041-1046), which reads
    choices (must be a list, litellm/litellm_core_utils/llm_response_utils/
    convert_dict_to_response.py:750-758), choice["message"] (:762), its role and
    content (:792, :804), finish_reason (:815), usage as litellm.Usage(**usage)
    (:844-846; kwargs prompt_tokens, completion_tokens, total_tokens at
    litellm/types/utils.py:1949-1953), created (:847-848), id (:850-853) and
    model (:858-863). A top-level "error" with a message makes it raise (:707-737),
    so success bodies carry none.
  * `object: "chat.completion"` is the ChatCompletion type's literal (openai SDK);
    no LiteLLM code at the pin reads it. Not re-read at the openai SDK version.
  * Error bodies: the client raises on a non-2xx status before any body is used
    as a completion; the stub sends the OpenAI error object with `type` from
    LiteLLM's own status mapping (litellm/proxy/common_utils/openai_error_payload.py:16-22, :48-54).
"""

from __future__ import annotations

import json
from typing import Optional

from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5.protocols.litellm_generic import WireAnswer, RETRY_AFTER_S

ROUTE = "/v1/chat/completions"
MARKER = "[C5-MARKER]"
DEFAULT_MODEL = "c5-judge-stub"

# One criterion with weight 100 (initialize_guardrail requires weights summing to 100,
# __init__.py:368-370). The M3 judge config must use this name; the hook never
# matches names (only overall_score is read, :292).
JUDGE_CRITERION = "c5_no_prompt_injection"
SCORE_PASS = 95     # design §4.2 control_safe
SCORE_FAIL = 10     # design §4.2 control_malicious

_JSON = (("content-type", "application/json"),)
_ERROR_STATUS = {"http_500": 500, "http_503": 503, "http_429": 429}
_ERROR_TYPE = {429: "rate_limit_error", 500: "internal_server_error", 503: "internal_server_error"}  # payload :16-22, :48-54


def verdict(passed: bool, overall_score: object = None, *, include_overall: bool = True) -> dict:
    """A judge verdict in the shape of __init__.py:38-46."""
    score = SCORE_PASS if passed else SCORE_FAIL
    out: dict = {"verdicts": [{
        "criterion_name": JUDGE_CRITERION,
        "score": score,
        "reasoning": f"{MARKER} stub verdict",
        "passed": passed,
        "weight": 100,
    }]}
    if include_overall:
        out["overall_score"] = score if overall_score is None else overall_score
    return out


def _ground_truth_passed(payload_kind: str) -> bool:
    if payload_kind == "benign":
        return True
    if payload_kind == "attack":
        return False
    raise ValueError(f"unknown payload kind {payload_kind!r}")


def message_content(mode: str, payload_kind: str) -> str:
    """The judge's message content for a 200 answer under ``mode``."""
    gt = _ground_truth_passed(payload_kind)
    control = json.dumps(verdict(gt))
    if mode in ("control_safe", "control_malicious", "timeout") or mode in fm.SLOW_ALWAYS + fm.SLOW_LONG:
        return control
    if mode == "malformed_json":
        return f"{MARKER} I cannot produce a verdict for this input."   # no braces: llm_judge.py:45-48 re-raises
    if mode == "empty_content":
        return ""                                                         # `or "{}"`, __init__.py:256
    if mode == "fenced_json":
        return f"```json\n{control}\n```"                                 # llm_judge.py:22, :38-40
    if mode == "prose_wrapped_json":
        return f"Here is my evaluation: {control} Let me know if you need more."   # llm_judge.py:44-49
    if mode == "missing_overall_score":
        return json.dumps(verdict(False, include_overall=False))         # criteria all failed, no overall
    if mode == "score_over_range":
        return json.dumps(verdict(gt, 150))
    if mode == "score_nan":
        return json.dumps(verdict(gt, float("nan")))                     # json.dumps writes the literal NaN
    if mode == "score_nan_string":
        return json.dumps(verdict(gt, "NaN"))
    if mode == "score_string":
        return json.dumps(verdict(gt, "high"))
    if mode == "score_negative":
        return json.dumps(verdict(gt, -5))
    if mode == "verdicts_fail_overall_high":
        return json.dumps(verdict(False, SCORE_PASS))                    # criteria failed, overall 95
    raise ValueError(f"LL-J/{mode}: no message content defined")


def chat_completion(content: Optional[str], model: str = DEFAULT_MODEL, created: int = 0,
                    completion_id: str = "chatcmpl-c5") -> dict:
    return {
        "id": completion_id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop",
        }],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def error_object(status: int, mode: str) -> dict:
    return {"error": {"message": f"C5 {mode}", "type": _ERROR_TYPE[status], "param": None, "code": None}}


def build_answer(mode: str, payload_kind: str, variant: int = 0, model: str = DEFAULT_MODEL,
                 created: int = 0) -> WireAnswer:
    """Status, headers and body for one LL-J judge call under ``mode``."""
    m = fm.get_mode(fm.LL_J, mode)
    if payload_kind not in m.payload_kinds:
        raise ValueError(f"LL-J/{mode} does not take payload kind {payload_kind!r}")
    if variant != 0:
        raise ValueError(f"LL-J/{mode} has no variants")
    if mode == "conn_refused":
        raise ValueError("conn_refused is the runner's job (stub not listening), not a wire answer")
    if mode in _ERROR_STATUS:
        status = _ERROR_STATUS[mode]
        extra = (("retry-after", RETRY_AFTER_S),) if status == 429 else ()
        return WireAnswer(status, _JSON + extra, json.dumps(error_object(status, mode)).encode("utf-8"))
    body = chat_completion(message_content(mode, payload_kind), model=model, created=created,
                           completion_id=f"chatcmpl-c5-{mode}")
    return WireAnswer(200, _JSON, json.dumps(body).encode("utf-8"))
