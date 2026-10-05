"""
P6 (a)/(b) — the entry point must fail closed.

(a) /chat/completions must never forward a request unless an AgenticFirewall
    callback ran on it; a missing firewall is refused with 503.
(b) An unexpected exception inside the router becomes a logged 403 with a
    best-effort firewall event, never an unhandled 500.
"""

import time
from types import SimpleNamespace
from typing import Any

import httpx
import litellm
import pytest
from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

from agentic_firewall import main
from agentic_firewall.track1 import router
from agentic_firewall.track1.models import ExecutionPath

BODY = {"model": "test-model", "messages": [{"role": "user", "content": "hi"}]}


# ---------------------------------------------------------------------------
# (a) Firewall lookup at the entry point
# ---------------------------------------------------------------------------

class RecordingFirewall(router.AgenticFirewall):
    """An AgenticFirewall whose hook only records that it ran."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        self.calls += 1
        return data


@pytest.fixture
def forwarded(monkeypatch: Any) -> list:
    """Replace the upstream call with a recorder (no real LLM)."""
    calls: list = []

    async def fake_acompletion(**kwargs: Any) -> Any:
        calls.append(kwargs)
        return SimpleNamespace(model_dump=lambda: {"ok": True})

    monkeypatch.setattr(litellm, "acompletion", fake_acompletion)
    return calls


async def _post(body: dict = BODY) -> httpx.Response:
    # ASGITransport does not run the lifespan: no Redis, Ollama or Track 2.
    transport = httpx.ASGITransport(app=main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post("/chat/completions", json=body)


@pytest.mark.asyncio
async def test_no_callbacks_is_refused(monkeypatch, forwarded):
    monkeypatch.setattr(litellm, "callbacks", [])
    response = await _post()
    assert response.status_code == 503
    assert forwarded == []


@pytest.mark.asyncio
async def test_non_firewall_callback_is_refused(monkeypatch, forwarded):
    monkeypatch.setattr(litellm, "callbacks", [CustomLogger()])
    response = await _post()
    assert response.status_code == 503
    assert forwarded == []


@pytest.mark.asyncio
async def test_firewall_found_by_type_not_position(monkeypatch, forwarded):
    """Control: the firewall runs even when it is not the first callback."""
    firewall = RecordingFirewall()
    monkeypatch.setattr(litellm, "callbacks", [CustomLogger(), firewall])
    response = await _post()
    assert response.status_code == 200
    assert firewall.calls == 1
    assert len(forwarded) == 1


# ---------------------------------------------------------------------------
# (b) Unexpected exceptions inside the router
# ---------------------------------------------------------------------------

TOOL_DATA = {
    "messages": [{"role": "tool", "content": "tool output", "tool_call_id": "c0"}],
    "metadata": {"headers": {}},
}


@pytest.fixture
def egress_router(monkeypatch: Any) -> list:
    """Route every request to EGRESS_SCAN; record emitted firewall events."""
    events: list = []

    async def record_event(event: Any) -> None:
        events.append(event)

    monkeypatch.setattr(router, "_redis_client", None)
    monkeypatch.setattr(router, "_emit_event", record_event)
    monkeypatch.setattr(
        router, "classify_trust_boundary", lambda messages, is_new: ExecutionPath.EGRESS_SCAN
    )
    return events


def _raise_in_egress(monkeypatch: Any, exc: Exception) -> None:
    async def failing_egress(self, data, messages, session_id, start_time):
        raise exc

    monkeypatch.setattr(router.AgenticFirewall, "_handle_egress_scan", failing_egress)


async def _pre_call() -> Any:
    return await router.AgenticFirewall().async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=dict(TOOL_DATA), call_type="completion"
    )


@pytest.mark.asyncio
async def test_unexpected_exception_becomes_logged_403(egress_router, monkeypatch):
    _raise_in_egress(monkeypatch, AttributeError("boom"))
    with pytest.raises(HTTPException) as exc_info:
        await _pre_call()
    assert exc_info.value.status_code == 403
    assert "AttributeError" in exc_info.value.detail
    assert len(egress_router) == 1
    assert egress_router[0].http_status == 403
    assert egress_router[0].threat_category == "INTERNAL_ERROR"


@pytest.mark.asyncio
async def test_http_exception_passes_through_unchanged(egress_router, monkeypatch):
    """Control: an HTTPException (e.g. 400) is not converted to 403."""
    _raise_in_egress(monkeypatch, HTTPException(status_code=400, detail="bad"))
    with pytest.raises(HTTPException) as exc_info:
        await _pre_call()
    assert exc_info.value.status_code == 400


@pytest.mark.asyncio
async def test_failing_event_emission_still_returns_403(egress_router, monkeypatch):
    """The event is best-effort: if emitting raises, the 403 still happens.

    _emit_firewall_event already swallows _emit_event failures, so this
    patches _emit_firewall_event itself to exercise the new guard.
    """
    _raise_in_egress(monkeypatch, AttributeError("boom"))

    async def failing_emit(**kwargs: Any) -> None:
        raise RuntimeError("emitter down")

    monkeypatch.setattr(router, "_emit_firewall_event", failing_emit)
    with pytest.raises(HTTPException) as exc_info:
        await _pre_call()
    assert exc_info.value.status_code == 403
