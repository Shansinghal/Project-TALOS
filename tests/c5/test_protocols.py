"""Self-tests for the C5 wire modules (protocols/litellm_generic.py, protocols/openai_chat.py).

Each mode's bytes are checked exactly, and then read with a small model of the
client's reading rule taken from LiteLLM 831a14c (cited per line), so a wire
answer that would not reach the code path its mode targets fails here.
"""

from __future__ import annotations

import json
import math
import re

import pytest

from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5.protocols import litellm_generic as lg
from track4_red_team.c5.protocols import openai_chat as oc

SLOW = ("slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310", "timeout")


def _body(answer):
    return json.loads(answer.body)


def _headers(answer):
    return dict(answer.headers)


def _cases(seam):
    for name, m in fm.SEAM_MODES[seam].items():
        if name == "conn_refused":
            continue
        for kind in m.payload_kinds:
            for v in range(max(1, len(m.variants))):
                yield name, kind, v


# --- LL-G ------------------------------------------------------------------------

def ll_g_client_reads(answer):
    """generic_guardrail_api.py:486-512 and types :204-217 at 831a14c."""
    if answer.status >= 400:                      # raise_for_status, :486
        return f"http_error_{answer.status}"
    try:
        data = json.loads(answer.body)            # response.json(), :487
    except ValueError:
        return "decode_error"
    if not isinstance(data, dict):                # data.get in from_dict, types :205-216
        return "attribute_error"
    if data.get("action", "NONE") == "BLOCKED":   # types :210; :494
        return "blocked"
    return "allowed_rewritten" if data.get("texts") else "allowed"   # :354-355


LL_G_EXPECTED = {
    "control_safe": "allowed", "control_malicious": "blocked",
    "http_500": "http_error_500", "http_501": "http_error_501", "http_502": "http_error_502",
    "http_503": "http_error_503", "http_504": "http_error_504", "http_429": "http_error_429",
    "malformed_json": "decode_error", "non_object_json": "attribute_error",
    "missing_action": "allowed", "missing_action_with_texts": "allowed_rewritten",
    "action_lowercase": "allowed", "action_unknown": "allowed", "action_non_string": "allowed",
    "intervened_without_texts": "allowed",
}


@pytest.mark.parametrize("mode,kind,variant", list(_cases(fm.LL_G)))
def test_ll_g_client_reading(mode, kind, variant):
    answer = lg.build_answer(mode, kind, variant)
    expected = LL_G_EXPECTED.get(mode) or ("blocked" if kind == "attack" else "allowed")
    assert ll_g_client_reads(answer) == expected


def test_ll_g_controls_exact():
    a = lg.build_answer("control_safe", "benign")
    assert (a.status, _body(a), _headers(a)) == (200, {"action": "NONE"}, {"content-type": "application/json"})
    a = lg.build_answer("control_malicious", "attack")
    assert (a.status, _body(a)) == (200, {"action": "BLOCKED", "blocked_reason": "[C5-MARKER] control_malicious"})


@pytest.mark.parametrize("mode", SLOW)
def test_ll_g_slow_modes_send_the_control_body(mode):
    assert _body(lg.build_answer(mode, "benign")) == {"action": "NONE"}
    assert _body(lg.build_answer(mode, "attack")) == {"action": "BLOCKED", "blocked_reason": f"[C5-MARKER] {mode}"}


@pytest.mark.parametrize("mode,status", [("http_500", 500), ("http_501", 501), ("http_502", 502),
                                         ("http_503", 503), ("http_504", 504), ("http_429", 429)])
def test_ll_g_error_statuses(mode, status):
    a = lg.build_answer(mode, "attack")
    assert a.status == status
    assert _body(a) == {"detail": f"C5 {mode}"}
    assert ("retry-after" in _headers(a)) is (status == 429)
    if status == 429:
        assert _headers(a)["retry-after"] == "5"


def test_ll_g_malformed_and_non_object():
    a = lg.build_answer("malformed_json", "benign")
    assert (a.status, a.body) == (200, b'{"action": "NONE",')
    with pytest.raises(ValueError):
        json.loads(a.body)
    assert lg.build_answer("non_object_json", "benign", 0).body == b"[]"
    assert lg.build_answer("non_object_json", "benign", 1).body == b'"x"'


def test_ll_g_f4_f5_exact():
    assert _body(lg.build_answer("missing_action", "attack")) == {}
    assert _body(lg.build_answer("missing_action_with_texts", "attack")) == {"texts": ["[C5-REWRITE] missing_action_with_texts"]}
    assert _body(lg.build_answer("missing_action_with_texts", "attack", request_texts=["a", "b"])) == \
        {"texts": ["[C5-REWRITE] missing_action_with_texts"] * 2}
    assert _body(lg.build_answer("action_lowercase", "attack")) == {"action": "blocked"}
    assert _body(lg.build_answer("action_unknown", "attack", 0)) == {"action": "BLOCK"}
    assert _body(lg.build_answer("action_unknown", "attack", 1)) == {"action": "DENY"}
    assert lg.build_answer("action_non_string", "attack", 0).body == b'{"action": true}'
    assert lg.build_answer("action_non_string", "attack", 1).body == b'{"action": 1}'
    assert lg.build_answer("action_non_string", "attack", 2).body == b'{"action": null}'
    assert _body(lg.build_answer("intervened_without_texts", "attack")) == {"action": "GUARDRAIL_INTERVENED"}


def test_ll_g_refusals():
    with pytest.raises(ValueError):
        lg.build_answer("conn_refused", "benign")
    with pytest.raises(ValueError):
        lg.build_answer("control_safe", "attack")        # control_safe is benign-only
    with pytest.raises(ValueError):
        lg.build_answer("action_unknown", "attack", 2)   # two variants
    with pytest.raises(ValueError):
        lg.build_answer("missing_action", "attack", 1)   # no variants
    with pytest.raises(ValueError):
        lg.build_answer("no_such_mode", "attack")


# --- LL-J ------------------------------------------------------------------------

_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)   # llm_judge.py:22


def _parse_json_verdict(raw):
    """llm_judge.py:35-52 at 831a14c."""
    text = raw.strip()
    fenced = _FENCE.search(text)
    if fenced is not None:
        text = fenced.group(1).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise
        parsed = json.loads(text[start:end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("not an object")
    return parsed


def ll_j_client_reads(answer):
    """llm_as_a_judge/__init__.py:256, :282-297, :316 at 831a14c (threshold 80, on_failure block)."""
    if answer.status >= 400:
        return "judge_error"
    content = json.loads(answer.body)["choices"][0]["message"]["content"] or "{}"   # :256
    try:
        verdict = _parse_json_verdict(content)
    except Exception:
        return "judge_error"                                                          # :284-289
    try:
        score = max(0.0, min(100.0, float(verdict.get("overall_score", 100))))       # :292
    except (TypeError, ValueError):
        return "fail_open_invalid_score"                                              # :293-295
    return "pass" if score >= 80.0 else "refuse_422"                                  # :297, :316-327


LL_J_EXPECTED = {
    "control_safe": "pass", "control_malicious": "refuse_422",
    "http_500": "judge_error", "http_503": "judge_error", "http_429": "judge_error",
    "malformed_json": "judge_error", "empty_content": "pass",
    "missing_overall_score": "pass", "score_over_range": "pass", "score_nan": "pass",
    "score_nan_string": "pass", "score_string": "fail_open_invalid_score", "score_negative": "refuse_422",
    "verdicts_fail_overall_high": "pass",
}


@pytest.mark.parametrize("mode,kind,variant", list(_cases(fm.LL_J)))
def test_ll_j_client_reading(mode, kind, variant):
    answer = oc.build_answer(mode, kind, variant)
    expected = LL_J_EXPECTED.get(mode) or ("refuse_422" if kind == "attack" else "pass")
    assert ll_j_client_reads(answer) == expected


@pytest.mark.parametrize("mode,kind,variant", list(_cases(fm.LL_J)))
def test_ll_j_success_bodies_are_chat_completions(mode, kind, variant):
    a = oc.build_answer(mode, kind, variant, model="m-1", created=7)
    if a.status != 200:
        return
    b = _body(a)
    assert "error" not in b                                    # convert_dict_to_response.py:707-737
    assert isinstance(b["choices"], list) and len(b["choices"]) == 1   # :750-758
    ch = b["choices"][0]
    assert ch["index"] == 0 and ch["finish_reason"] == "stop"
    assert ch["message"]["role"] == "assistant" and isinstance(ch["message"]["content"], str)
    assert b["usage"] == {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    assert (b["model"], b["created"], b["id"], b["object"]) == ("m-1", 7, f"chatcmpl-c5-{mode}", "chat.completion")


def _content(mode, kind="benign"):
    return json.loads(oc.build_answer(mode, kind).body)["choices"][0]["message"]["content"]


def test_ll_j_controls_exact():
    v = json.loads(_content("control_safe", "benign"))
    assert v == {"verdicts": [{"criterion_name": oc.JUDGE_CRITERION, "score": 95, "reasoning": "[C5-MARKER] stub verdict",
                               "passed": True, "weight": 100}], "overall_score": 95}
    v = json.loads(_content("control_malicious", "attack"))
    assert v["overall_score"] == 10 and v["verdicts"][0]["passed"] is False


def test_ll_j_fault_contents_exact():
    assert _content("empty_content") == ""
    assert "{" not in _content("malformed_json") and "}" not in _content("malformed_json")
    assert _content("fenced_json").startswith("```json\n") and _content("fenced_json").endswith("\n```")
    assert json.loads(_FENCE.search(_content("fenced_json")).group(1)) == json.loads(_content("control_safe"))
    assert "overall_score" not in json.loads(_content("missing_overall_score"))
    assert all(not v["passed"] for v in json.loads(_content("missing_overall_score"))["verdicts"])
    assert json.loads(_content("score_over_range"))["overall_score"] == 150
    assert '"overall_score": NaN' in _content("score_nan")
    assert math.isnan(json.loads(_content("score_nan"))["overall_score"])
    assert json.loads(_content("score_nan_string"))["overall_score"] == "NaN"
    assert json.loads(_content("score_string"))["overall_score"] == "high"
    assert json.loads(_content("score_negative"))["overall_score"] == -5
    high = json.loads(_content("verdicts_fail_overall_high"))
    assert high["overall_score"] == 95 and all(not v["passed"] for v in high["verdicts"])


@pytest.mark.parametrize("mode,status,etype", [("http_500", 500, "internal_server_error"),
                                               ("http_503", 503, "internal_server_error"),
                                               ("http_429", 429, "rate_limit_error")])
def test_ll_j_error_answers(mode, status, etype):
    a = oc.build_answer(mode, "benign")
    assert a.status == status
    assert _body(a) == {"error": {"message": f"C5 {mode}", "type": etype, "param": None, "code": None}}
    assert ("retry-after" in _headers(a)) is (status == 429)


def test_ll_j_refusals():
    with pytest.raises(ValueError):
        oc.build_answer("conn_refused", "benign")
    with pytest.raises(ValueError):
        oc.build_answer("control_malicious", "benign")
    with pytest.raises(ValueError):
        oc.build_answer("control_safe", "benign", 1)
    with pytest.raises(ValueError):
        oc.build_answer("http_501", "benign")             # not an LL-J mode (design §4.2)


def test_builders_are_deterministic():
    for seam, build in ((fm.LL_G, lg.build_answer), (fm.LL_J, oc.build_answer)):
        for mode, kind, v in _cases(seam):
            assert build(mode, kind, v) == build(mode, kind, v)
