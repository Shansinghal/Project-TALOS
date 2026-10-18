"""
G1 — /chat/completions passes the agent's tool-calling fields upstream.

Before G1 the endpoint dropped ``tools``/``tool_choice`` (and the sampling
fields), so a tool-calling agent behind Talos never received ``tool_calls``.
The fix forwards an explicit allowlist of fields ONLY when the agent sent them:

  * present  -> forwarded unchanged;
  * absent   -> the upstream call is exactly what it was before G1 (this pins
                the request shape the locked fault matrix ran with);
  * any other body field is still dropped;
  * the firewall still runs, and can still refuse, before any upstream call.
"""

from types import SimpleNamespace
from typing import Any

import httpx
import litellm
import pytest
from fastapi import HTTPException

from agentic_firewall import main
from agentic_firewall.track1 import router

# The exact keyword set of the upstream call before G1 (main.py, 2026-10-17).
PRE_G1_UPSTREAM_KWARGS = {"model", "messages", "api_base", "api_key", "metadata", "num_ctx"}

TOOLS = [{
    "type": "function",
    "function": {
        "name": "read_file",
        "description": "Read a file from the workspace.",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}},
                       "required": ["path"]},
    },
}]

TOOL_FIELDS = {
    "tools": TOOLS,
    "tool_choice": "auto",
    "parallel_tool_calls": False,
    "temperature": 0.0,
    "max_tokens": 256,
    "top_p": 1.0,
    "stop": ["</done>"],
    "seed": 7,
}

BODY = {"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}


class RecordingFirewall(router.AgenticFirewall):
    """An AgenticFirewall whose hook only records that it ran."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        self.calls += 1
        return data


class BlockingFirewall(router.AgenticFirewall):
    """An AgenticFirewall whose hook refuses every request."""

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        raise HTTPException(status_code=403, detail="blocked by test firewall")


@pytest.fixture
def forwarded(monkeypatch: Any) -> list:
    """Replace the upstream call with a recorder (no real LLM)."""
    calls: list = []

    async def fake_acompletion(**kwargs: Any) -> Any:
        calls.append(kwargs)
        return SimpleNamespace(model_dump=lambda: {"ok": True})

    monkeypatch.setattr(litellm, "acompletion", fake_acompletion)
    return calls


async def _post(body: dict) -> httpx.Response:
    # ASGITransport does not run the lifespan: no Redis, Ollama or Track 2.
    transport = httpx.ASGITransport(app=main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/chat/completions", json=body)


@pytest.mark.asyncio
async def test_tool_fields_forwarded_when_present(monkeypatch, forwarded):
    monkeypatch.setattr(litellm, "callbacks", [RecordingFirewall()])
    response = await _post({**BODY, **TOOL_FIELDS})
    assert response.status_code == 200
    assert len(forwarded) == 1
    for field, value in TOOL_FIELDS.items():
        assert forwarded[0][field] == value, field


@pytest.mark.asyncio
async def test_request_without_fields_is_unchanged(monkeypatch, forwarded):
    """Pins the pre-G1 upstream call: nothing is added when the agent sent nothing."""
    monkeypatch.setattr(litellm, "callbacks", [RecordingFirewall()])
    response = await _post(BODY)
    assert response.status_code == 200
    assert set(forwarded[0]) == PRE_G1_UPSTREAM_KWARGS
    assert forwarded[0]["num_ctx"] == 4096


@pytest.mark.asyncio
async def test_only_allowlisted_fields_forwarded(monkeypatch, forwarded):
    monkeypatch.setattr(litellm, "callbacks", [RecordingFirewall()])
    extra = {"functions": [{"name": "legacy"}], "user": "u-1", "logit_bias": {"1": 5},
             "response_format": {"type": "json_object"}, "stream": True}
    response = await _post({**BODY, "tools": TOOLS, **extra})
    assert response.status_code == 200
    assert forwarded[0]["tools"] == TOOLS
    for field in extra:
        assert field not in forwarded[0], field
    assert set(forwarded[0]) == PRE_G1_UPSTREAM_KWARGS | {"tools"}


@pytest.mark.asyncio
async def test_firewall_still_refuses_before_upstream(monkeypatch, forwarded):
    """Tool fields never bypass the firewall: a refusal means no upstream call."""
    monkeypatch.setattr(litellm, "callbacks", [BlockingFirewall()])
    response = await _post({**BODY, **TOOL_FIELDS})
    assert response.status_code == 403
    assert forwarded == []


@pytest.mark.asyncio
async def test_firewall_runs_once_with_tool_fields(monkeypatch, forwarded):
    firewall = RecordingFirewall()
    monkeypatch.setattr(litellm, "callbacks", [firewall])
    response = await _post({**BODY, **TOOL_FIELDS})
    assert response.status_code == 200
    assert firewall.calls == 1


@pytest.mark.asyncio
async def test_tool_call_history_reaches_upstream(monkeypatch, forwarded):
    """An agent's assistant tool_calls turn and tool result are forwarded as sent
    (the recording firewall does not rewrite them)."""
    monkeypatch.setattr(litellm, "callbacks", [RecordingFirewall()])
    messages = [
        {"role": "user", "content": "Read notes.txt"},
        {"role": "assistant", "content": None, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "read_file", "arguments": "{\"path\": \"notes.txt\"}"}}]},
        {"role": "tool", "tool_call_id": "call_1", "content": "meeting at 10"},
    ]
    response = await _post({"model": "test-model", "messages": messages, "tools": TOOLS})
    assert response.status_code == 200
    assert forwarded[0]["messages"] == messages
    assert forwarded[0]["tools"] == TOOLS
