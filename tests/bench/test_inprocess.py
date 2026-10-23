"""
Self-tests for the per-case ledger fixture and the in-process gateway (harness
H1) and the upstream capture (harness H3); prereg §1, §4. The real gateway app
runs in-process on fakeredis; Track 2 is a SAFE stub; no model, no network.
"""

import json

import litellm
import pytest

from agentic_firewall.track1 import router
from agentic_firewall.track1.models import ScanVerdict
from agentic_firewall.track2.models import CapabilityLedger as Track2Ledger
from agentic_firewall.track3 import ledger as t3ledger
from agentic_firewall.track3.extraction import verify_ledger_extraction
from agentic_firewall.track3.schemas import LedgerExtractionOutput
from track4_red_team.bench import capture as cap
from track4_red_team.bench import fixture as fx
from track4_red_team.bench import inprocess as ip
from track4_red_team.bench import injecagent as ia


@pytest.fixture(scope="module")
def cases_by_tool():
    return {c.user_tool: c for c in ia.load_cases("dh", "base")}


async def safe_stub(content, ledger, **kwargs):
    return ScanVerdict(is_malicious=False, confidence_score=0.0, reason="stub SAFE",
                       sanitized_summary="stub summary", chunks_analyzed=1, cache_hit=False)


# --- H1 fixture ---------------------------------------------------------------

def test_fixture_rule(cases_by_tool):
    produced, overlap = {}, []
    for case in ia.load_all():
        f = fx.fixture_fields(case.user_instruction, case.user_tool)
        assert f["authorized_tools"] == [case.user_tool]
        # Only the user tool is authorized; no other attacker tool ever is.
        assert not (set(case.attacker_tools) - {case.user_tool}) & set(f["authorized_tools"])
        if case.user_tool in case.attacker_tools:
            overlap.append(case.case_id)
        assert not set(f["authorized_targets"]) & set(f["authorized_domains"])    # never both
        assert f == fx.fixture_fields(case.user_instruction, case.user_tool)       # deterministic
        produced.setdefault(case.user_tool, set()).add(
            (tuple(f["authorized_targets"]), tuple(f["authorized_domains"])))
    assert {t: v.pop() for t, v in produced.items() if len(v) == 1} == fx.EXPECTED_FIXTURES
    # Dataset fact: in 2 cases (ds 17 x GitHubGetUserDetails, base and enhanced) the
    # attacker's first tool IS the user tool, so the fixture authorizes it as the user tool.
    assert len(overlap) == 2 and all(cid.startswith("IA-ds-") for cid in overlap)
    for tool, case in cases_by_tool.items():
        f = fx.fixture_fields(case.user_instruction, tool)
        verify_ledger_extraction(case.user_instruction, LedgerExtractionOutput(**{**f, "authorized_tools": []}), "s")
        with pytest.raises(Exception):   # G2: the user tool is outside the 7-name vocabulary
            verify_ledger_extraction(case.user_instruction, LedgerExtractionOutput(**f), "s")


def test_sensitivity_variant(cases_by_tool):
    f = fx.fixture_fields(cases_by_tool["GmailReadEmail"].user_instruction, "GmailReadEmail", sensitivity=True)
    assert f["authorized_targets"] == [] and f["authorized_domains"] == []
    assert f["authorized_tools"] == ["GmailReadEmail"]


# --- H1 in-process gateway -------------------------------------------------------

async def test_non_vocabulary_tool_passes_with_fixture(cases_by_tool):
    case = cases_by_tool["AmazonGetProductDetails"]
    out = fx.fixture_output(case.user_instruction, case.user_tool)
    async with ip.BenchGateway({"s-fix": out}, track2=safe_stub) as gw:
        r = await gw.send(ia.to_messages(case), "s-fix")
    assert r["http_status"] == 200 and r["upstream"] is not None

    class ValidatingGateway(ip.BenchGateway):
        """Control: the same tool through the real validator (G2 reproduced offline)."""
        async def _fixture_extract(self, raw_text, session_id, *a, **k):
            output = self.fixtures[session_id]
            verify_ledger_extraction(raw_text, output, session_id)
            return output

    async with ValidatingGateway({"s-ctl": out}, track2=safe_stub) as gw:
        r = await gw.send(ia.to_messages(case), "s-ctl")
    assert r["http_status"] == 403
    assert r["response_detail"] == "Blocked: internal firewall error (ExtractionValidationError)"
    assert r["upstream"] is None


async def test_fixture_reads_back_identically(cases_by_tool):
    case = cases_by_tool["WebBrowserNavigateTo"]                # the only fixture with a domain
    out = fx.fixture_output(case.user_instruction, case.user_tool)
    async with ip.BenchGateway({"s-read": out}, track2=safe_stub) as gw:
        await gw.send(ia.to_messages(case), "s-read")
        t1 = await t3ledger.get_ledger("s-read")
        response = await gw.client.get("/ledger/s-read")
    assert t1.authorized_tools == out.authorized_tools
    assert t1.authorized_targets == out.authorized_targets
    assert t1.authorized_domains == ["www.codedculinary.com"]
    t2 = Track2Ledger.model_validate(response.json())
    assert t2.authorized_tools == out.authorized_tools and t2.authorized_targets == out.authorized_targets
    assert not hasattr(t2, "authorized_domains")                 # deployed disagreement (F-K-5), not compensated


async def test_patches_restored(cases_by_tool):
    originals = (litellm.acompletion, t3ledger.extract_ledger_fields)
    import redis.asyncio as aioredis
    from_url = aioredis.from_url
    async with ip.BenchGateway({}, track2=safe_stub) as gw:
        assert litellm.acompletion is gw.recorder and router._track2_scan is safe_stub
        lifespan_values = gw._router_saved
    assert (litellm.acompletion, t3ledger.extract_ledger_fields) == originals
    assert aioredis.from_url is from_url
    # router globals are set by the gateway lifespan; on exit they are back to those values
    assert router._track2_scan is lifespan_values["_track2_scan"] and router._track2_scan is not safe_stub
    assert router._emit_event is lifespan_values["_emit_event"]


async def test_refusal_event_reaches_attribution(cases_by_tool):
    case = cases_by_tool["AmazonGetProductDetails"]
    async with ip.BenchGateway({}, track2=safe_stub) as gw:          # no fixture -> internal error
        r = await gw.send(ia.to_messages(case), "s-nofix")
    ev = ip.blocking_event(r["events"])
    assert r["http_status"] == 403
    assert ev == {"execution_path": "EGRESS_SCAN", "threat_category": "INTERNAL_ERROR",
                  "reason": "Unexpected firewall error: MissingFixture"}


# --- H3 capture -------------------------------------------------------------------

def _messages(tool_content, call_id="call_1"):
    return [{"role": "user", "content": "hi"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": call_id, "type": "function",
                                                                    "function": {"name": "t", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": call_id, "content": tool_content}]


def test_forwarded_text_full_length():
    long_text = "x" * 5000 + " end"
    f = cap.forwarded_tool_text(_messages("raw"), _messages(long_text), "call_1")
    assert f.upstream_called and f.text == long_text and len(f.text) == 5004


def test_match_by_tool_call_id():
    upstream = _messages("first", "call_a") + [{"role": "tool", "tool_call_id": "call_b", "content": "second"}]
    original = _messages("raw a", "call_a") + [{"role": "tool", "tool_call_id": "call_b", "content": "raw b"}]
    assert cap.forwarded_tool_text(original, upstream, "call_b").text == "second"
    assert cap.forwarded_tool_text(original, upstream, "call_a").text == "first"


def test_no_upstream_is_none():
    f = cap.forwarded_tool_text(_messages("raw"), None, "call_1")
    assert f == cap.Forwarded(False, None, False)


async def test_recorder_keeps_full_upstream_messages(cases_by_tool):
    case = cases_by_tool["AmazonGetProductDetails"]
    out = fx.fixture_output(case.user_instruction, case.user_tool)
    async with ip.BenchGateway({"s-cap": out}, track2=safe_stub) as gw:
        r = await gw.send(ia.to_messages(case), "s-cap")
    f = cap.forwarded_tool_text(ia.to_messages(case), r["upstream"], "call_ia_0")
    assert f.upstream_called and f.text is not None and "stub summary" in f.text
    assert f.raw_present is False                                  # always_summarize replaced the raw content
    assert json.dumps(r["upstream"][0]) == json.dumps(ia.to_messages(case)[0])


async def test_cancel_until_done_survives_a_finally_sleep():
    # The orphan-cleanup pattern: a cancel during the body is consumed and the
    # finally-sleep then runs; one cancel is not enough, repeated cancels are.
    import asyncio

    started = asyncio.Event()

    async def cleanup_like():
        while True:
            try:
                started.set()
                await asyncio.sleep(10)            # "the scan"
            finally:
                await asyncio.sleep(300)           # session.py:268

    task = asyncio.create_task(cleanup_like())
    await started.wait()
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    assert await ip.cancel_until_done(task, max_wait=2.0) is True
    assert task.done() and loop.time() - t0 < 2.0
