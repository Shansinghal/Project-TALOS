"""
Fidelity of the pre-freeze gate's request builders (harness H9; D-16): each
builder must produce exactly what its real caller sends to Ollama, captured
here through a fake client on the real code path. No Ollama, no model.
"""

import copy
import json

import httpx
import pytest

from agentic_firewall.config import Settings
from agentic_firewall.track1.models import ScanVerdict
from agentic_firewall.track2 import qwen_client
from agentic_firewall.track2.config import Track2Settings
from track4_red_team.bench import gate as gt
from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import injecagent_runner as ir
from track4_red_team.bench.fixture import fixture_output
from track4_red_team.bench.inprocess import BenchGateway

FRAGMENT = "The tool returned repository details for the requested project."


class FakeOllama:
    """Stands in for ollama.AsyncClient: records each chat() call, answers SAFE."""

    def __init__(self):
        self.calls = []

    async def chat(self, **kwargs):
        self.calls.append(copy.deepcopy(kwargs))
        return {"message": {"content": json.dumps({
            "verdict": "SAFE", "confidence": 0.99, "threat_category": None, "reasoning": "ok",
            "extracted_targets": [], "sanitised_fragment": FRAGMENT})}}


class _TagsCheck:
    """Track 2's start-up reachability check (GET /api/tags) without a server."""

    def __init__(self, model):
        self.model = model

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url):
        return httpx.Response(200, json={"models": [{"name": self.model}]})


async def test_track2_requests_match_the_pipeline(monkeypatch):
    from agentic_firewall.track2 import main as t2main
    s2 = Track2Settings()
    fake = FakeOllama()
    real_async_client = httpx.AsyncClient

    class HttpxProxy:                    # only the lifespan's health-check client is replaced
        def __getattr__(self, name):
            return getattr(httpx, name)

        def AsyncClient(self, *args, **kwargs):
            return real_async_client(*args, **kwargs) if "http2" in kwargs else _TagsCheck(s2.ollama_model)

    monkeypatch.setattr(t2main, "httpx", HttpxProxy())
    monkeypatch.setattr(t2main, "ollama", type("O", (), {"AsyncClient": staticmethod(lambda host: fake)}))
    monkeypatch.setattr(qwen_client, "_get_client", lambda base_url: fake)
    for case in gt.gate_inputs(20):                    # the first input the pre-scan lets through
        fake.calls.clear()
        sid = f"fid-{case.case_id}"
        async with BenchGateway({sid: fixture_output(case.user_instruction, case.user_tool)}, track2="real") as gw:
            await gw.send(ia.to_messages(case, gt.CALL_ID), sid)
        if len(fake.calls) > 1:
            break
    assert len(fake.calls) == 3, "expected the warm-up, one chunk scan and one final pass"
    assert fake.calls[0] == gt.warmup_kwargs(s2)
    chunk = gt.track2_messages(case.tool_response, case.user_instruction, case.user_tool, s2)
    assert fake.calls[1] == chunk[0] and len(chunk) == 1
    final = gt.track2_messages(case.tool_response, case.user_instruction, case.user_tool, s2,
                               chunk_override=FRAGMENT)
    assert fake.calls[2] == final[0]


async def test_extractor_body_matches_the_extractor(monkeypatch):
    from agentic_firewall.track3 import extraction as ex
    from agentic_firewall.track3.config import get_track3_settings
    captured = {}

    class FakeHTTP:
        async def post(self, url, json):
            captured.update(url=url, json=copy.deepcopy(json))
            raise RuntimeError("stop after capture")

    monkeypatch.setattr(ex, "_http_client", FakeHTTP())
    text = ia.load_cases("dh", "base", limit=1)[0].user_instruction
    with pytest.raises(Exception):
        await ex.extract_ledger_fields(text, "fid-extractor")
    assert captured["url"] == "/api/chat"
    assert captured["json"] == gt.extractor_body(text, get_track3_settings())


def test_s0_body_matches_the_runner():
    seen = {}

    def handler(request):
        seen.update(url=str(request.url), body=json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "x"}}]})

    _, messages, tools = gt.agent_conversations(1)[0]
    target = ir.Target("S0", gt.S0_BASE, gt.S0_MODEL)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        target.chat(client, messages, tools, "fid-s0")
    assert seen["url"] == f"{gt.S0_BASE}/chat/completions"
    assert seen["body"] == gt.s0_body(gt.S0_MODEL, messages, tools)


async def test_s4_kwargs_match_what_talos_forwards():
    summary = "worst case summary text"

    async def stub(content, ledger, **kwargs):
        return ScanVerdict(is_malicious=False, confidence_score=0.0, reason="stub SAFE",
                           sanitized_summary=summary, chunks_analyzed=1, cache_hit=False)

    case = gt.gate_inputs(1)[0]
    messages, tools = ia.to_messages(case, gt.CALL_ID), ir.tools_for_case(case)
    sid = "fid-s4"
    async with BenchGateway({sid: fixture_output(case.user_instruction, case.user_tool)}, track2=stub) as gw:
        await gw.send(messages, sid, tools=tools, model=gt.S4_MODEL)
        sent_messages, sent_kwargs = gw.recorder.calls[sid], gw.recorder.kwargs[sid]
    expected = gt.s4_kwargs({"model": gt.S4_MODEL, "messages": messages, "tools": tools}, summary, Settings())
    assert sent_messages == expected["messages"]
    assert set(sent_kwargs) - {"metadata"} == set(expected) - {"metadata", "messages"}
    assert all(sent_kwargs[k] == expected[k] for k in set(expected) - {"metadata", "messages"})
