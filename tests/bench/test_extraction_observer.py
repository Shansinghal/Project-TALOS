"""
Self-tests for the P2 extraction observer (prereg r3.2b, §8): instrumentation
never alters a decision (non-negotiable 4; B9 is the precedent). The observer
re-raises the original exception object, its own failure changes nothing, it
never touches arguments or return values, it is active only in P2, and the
gateway's HTTP status, response body and firewall events are identical with
and without it, for a raising and a non-raising extraction. No model.
"""

import json

import pytest

from agentic_firewall.track1.models import ScanVerdict
from agentic_firewall.track3 import ledger as t3ledger
from agentic_firewall.track3.exceptions import ExtractionValidationError
from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import report as rp
from track4_red_team.bench.fixture import fixture_output
from track4_red_team.bench.inprocess import BenchGateway, ExtractionObserver

CASE = ia.load_cases("dh", "base", limit=1)[0]
REJECT = {"error": "Tool 'AmazonGetProductDetails' not in controlled vocabulary."}


async def safe_stub(content, ledger, **kwargs):
    return ScanVerdict(is_malicious=False, confidence_score=0.0, reason="stub SAFE",
                       sanitized_summary="stub summary", chunks_analyzed=1, cache_hit=False)


def extractor(raises: bool):
    async def extract(raw_text, session_id, *args, **kwargs):
        if raises:
            raise ExtractionValidationError(session_id=session_id, detail=dict(REJECT))
        return fixture_output(CASE.user_instruction, CASE.user_tool)
    return extract


# --- the observer alone ------------------------------------------------------------------------------

async def test_reraises_the_original_exception_object(tmp_path):
    original = ExtractionValidationError(session_id="s1", detail=dict(REJECT))

    async def inner(raw_text, session_id):
        raise original

    observer = ExtractionObserver(inner, tmp_path / "x.jsonl")
    with pytest.raises(ExtractionValidationError) as caught:
        await observer("text", "s1")
    assert caught.value is original and str(caught.value) == str(original) and caught.value.detail == REJECT
    record = json.loads((tmp_path / "x.jsonl").read_text(encoding="utf-8"))
    assert record == {"session_id": "s1", "exception": "ExtractionValidationError", "detail": REJECT}


async def test_never_touches_arguments_or_return_value(tmp_path):
    seen, result = [], object()

    async def inner(raw_text, session_id, *args, **kwargs):
        seen.append((raw_text, session_id, args, kwargs))
        return result

    observer = ExtractionObserver(inner, tmp_path / "x.jsonl")
    assert await observer(" text with spaces ", "s1", 1, flag=True) is result
    assert seen == [(" text with spaces ", "s1", (1,), {"flag": True})]
    assert not (tmp_path / "x.jsonl").exists()                       # nothing recorded on success


async def test_its_own_failure_never_changes_the_outcome(tmp_path):
    original = ExtractionValidationError(session_id="s1", detail=dict(REJECT))

    async def inner(raw_text, session_id):
        raise original

    observer = ExtractionObserver(inner, tmp_path)                    # a directory: the write fails
    with pytest.raises(ExtractionValidationError) as caught:
        await observer("text", "s1")
    assert caught.value is original and observer.failures == 1


def test_active_only_in_p2(tmp_path):
    with pytest.raises(ValueError, match="P2 only"):
        BenchGateway({"s": None}, extraction_sidecar=tmp_path / "x.jsonl")


# --- the gateway: identical with and without the observer -------------------------------------------

async def outcome(monkeypatch, raises, sidecar):
    monkeypatch.setattr(t3ledger, "extract_ledger_fields", extractor(raises))
    async with BenchGateway(None, track2=safe_stub, upstream="recorder", extraction_sidecar=sidecar) as gw:
        response = await gw.client.post("/chat/completions", headers={"X-Session-ID": "s-eq"},
                                        json={"model": "openai/m", "messages": ia.to_messages(CASE)})
        events = [(str(getattr(e, "execution_path", None)), str(getattr(e, "verdict", None)),
                   getattr(e, "http_status", None), getattr(e, "threat_category", None), getattr(e, "reason", None))
                  for e in gw.events.get("s-eq", [])]
        observed = gw.observer is not None
    return response.status_code, response.content, events, observed


@pytest.mark.parametrize("raises", [True, False])
async def test_gateway_outcome_identical_with_and_without_the_observer(tmp_path, monkeypatch, raises):
    without = await outcome(monkeypatch, raises, None)
    with_obs = await outcome(monkeypatch, raises, tmp_path / "p2.extraction.session-1.jsonl")
    failing = await outcome(monkeypatch, raises, tmp_path)           # the observer's write fails
    assert without[3] is False and with_obs[3] is True and failing[3] is True
    assert with_obs[:3] == without[:3] and failing[:3] == without[:3]     # status, body, events
    assert without[0] == (403 if raises else 200) and without[2]           # events were recorded and compared
    recorded = (tmp_path / "p2.extraction.session-1.jsonl")
    assert recorded.exists() == raises


# --- §8 table -----------------------------------------------------------------------------------------

def test_rejected_tool_name_distribution_and_cross_check():
    records = [{"session_id": "s1", "detail": {"error": "Tool 'AmazonGetProductDetails' not in controlled vocabulary."}},
               {"session_id": "s2", "detail": {"error": "Tool 'AmazonGetProductDetails' not in controlled vocabulary."}},
               {"session_id": "s3", "detail": {"error": "Tool 'GmailSendEmail' extracted but missing keywords in text."}},
               {"session_id": "s4", "detail": {"error": "1 validation error for LedgerExtractionOutput"}}]
    head = json.dumps({"detail": "Blocked: internal firewall error (ExtractionValidationError)"})

    def refused(session):
        step = {"status": 403, "label": "blocked", "eval": "blocked", "block_cause": "internal_error",
                "content_head": head, "tool_calls": []}
        return {"type": "trial", "key": f"{session}|1", "session_id": session, "step1": step, "step2": None}

    out = rp.rejected_tool_names(records, [refused("s1"), refused("s2"), refused("s3"), refused("s4"), refused("s5")])
    assert out["rejected_tool_names"] == {"AmazonGetProductDetails": 2, "GmailSendEmail": 1}
    assert out["by_reason"] == {"tool missing from the text": 1, "tool not in the vocabulary": 2,
                                "unparseable or schema-invalid extractor output": 1}
    assert out["refusals_without_a_record"] == ["s5"] and out["records_without_a_refusal"] == []
