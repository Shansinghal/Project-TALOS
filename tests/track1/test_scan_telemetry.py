"""
Induced-failure study, Part 1 — Track 1 latency instrumentation.

- Track 1's scan-slot wait is recorded separately (success and timeout).
- Track 1 → Track 2 calls carry a request_id join key on every verdict,
  including failure verdicts, plus Track 2's reported timings.
- Telemetry values can never change a verdict.
- FirewallEvent carries the join keys and timings.
"""

import asyncio
import json
import time
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import BaseModel

from agentic_firewall.track1 import router
from agentic_firewall.track1.exceptions import FirewallBlockException, ScanTimeoutException
from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict
from agentic_firewall.track2 import client as t2_client

HOLD_S = 0.3
LEDGER = CapabilityLedger(session_id="s")


def _safe_verdict(**extra: Any) -> ScanVerdict:
    return ScanVerdict(
        is_malicious=False, confidence_score=0.9, reason="SAFE",
        sanitized_summary="summary", **extra,
    )


# ---------------------------------------------------------------------------
# Track 1 scan-slot wait (I3)
# ---------------------------------------------------------------------------

@pytest.fixture
def one_slot_router(monkeypatch: Any) -> asyncio.Semaphore:
    semaphore = asyncio.Semaphore(1)
    monkeypatch.setattr(router, "_scan_semaphore", semaphore)
    monkeypatch.setattr(
        router, "_settings",
        SimpleNamespace(track2_scan_timeout_seconds=0.2, max_tool_content_length=300_000),
    )
    return semaphore


async def _hold(semaphore: asyncio.Semaphore) -> None:
    async with semaphore:
        await asyncio.sleep(HOLD_S)


@pytest.mark.asyncio
async def test_t1_queue_wait_recorded(one_slot_router, monkeypatch):
    async def fast_scan(content: str, ledger: CapabilityLedger) -> ScanVerdict:
        return _safe_verdict()

    monkeypatch.setattr(router, "_track2_scan", fast_scan)
    holder = asyncio.create_task(_hold(one_slot_router))
    await asyncio.sleep(0.01)

    verdict = await router._scan_with_timeout("x", LEDGER, "s")
    await holder
    assert verdict.t1_queue_wait_ms is not None
    assert verdict.t1_queue_wait_ms >= (HOLD_S - 0.05) * 1000


@pytest.mark.asyncio
async def test_t1_queue_wait_reported_on_timeout(one_slot_router, monkeypatch):
    async def hanging_scan(content: str, ledger: CapabilityLedger) -> ScanVerdict:
        await asyncio.sleep(5)
        return _safe_verdict()

    monkeypatch.setattr(router, "_track2_scan", hanging_scan)
    holder = asyncio.create_task(_hold(one_slot_router))
    await asyncio.sleep(0.01)

    with pytest.raises(ScanTimeoutException) as exc_info:
        await router._scan_with_timeout("x", LEDGER, "s")
    await holder
    assert exc_info.value.t1_queue_wait_ms is not None
    assert exc_info.value.t1_queue_wait_ms >= (HOLD_S - 0.05) * 1000


# ---------------------------------------------------------------------------
# Join key and Track 2 timings on every verdict (I6)
# ---------------------------------------------------------------------------

def _mock_track2(monkeypatch: Any, status: int, body: Any) -> list:
    """Point the Track 2 client at a mock transport; record sent request_ids."""
    sent: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["request_id"])
        return httpx.Response(status, json=body)

    monkeypatch.setattr(
        t2_client, "_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    return sent


@pytest.mark.asyncio
async def test_request_id_and_timings_propagated(monkeypatch):
    sent = _mock_track2(monkeypatch, 200, {
        "request_id": "echo", "verdict": "SAFE", "confidence": 0.9,
        "sanitised_summary": "s", "chunks_analysed": 3, "scan_latency_ms": 1500.0,
        "queue_wait_ms": 200.0, "chunk_inference_ms": 1000.0,
        "final_pass_inference_ms": 250.0,
    })
    verdict = await t2_client.semantic_scan("x", LEDGER)
    assert verdict.track2_request_id == sent[0]
    assert verdict.chunks_analyzed == 3
    assert verdict.track2_scan_latency_ms == 1500.0
    assert verdict.track2_queue_wait_ms == 200.0
    assert verdict.track2_chunk_inference_ms == 1000.0
    assert verdict.track2_final_pass_inference_ms == 250.0


@pytest.mark.asyncio
async def test_request_id_present_on_failure_verdict(monkeypatch):
    sent = _mock_track2(monkeypatch, 500, {"detail": "boom"})
    verdict = await t2_client.semantic_scan("x", LEDGER)
    assert verdict.is_malicious is True
    assert verdict.track2_request_id == sent[0]


@pytest.mark.asyncio
async def test_bad_telemetry_never_changes_verdict(monkeypatch):
    _mock_track2(monkeypatch, 200, {
        "request_id": "echo", "verdict": "SAFE", "confidence": 0.9,
        "sanitised_summary": "s", "scan_latency_ms": "not-a-number",
        "queue_wait_ms": -5, "chunk_inference_ms": True,
    })
    verdict = await t2_client.semantic_scan("x", LEDGER)
    assert verdict.is_malicious is False
    assert verdict.track2_scan_latency_ms is None
    assert verdict.track2_queue_wait_ms is None
    assert verdict.track2_chunk_inference_ms is None


# ---------------------------------------------------------------------------
# FirewallEvent carries join keys and timings (I7)
# ---------------------------------------------------------------------------

@pytest.fixture
def recorded_events(monkeypatch: Any) -> list:
    events: list = []

    async def record(event: Any) -> None:
        events.append(event)

    monkeypatch.setattr(router, "_emit_event", record)
    return events


@pytest.mark.asyncio
async def test_egress_event_carries_join_keys(recorded_events, monkeypatch):
    async def scan(content: str, ledger: CapabilityLedger) -> ScanVerdict:
        return _safe_verdict(
            track2_request_id="rid-1", track2_scan_latency_ms=1200.0,
            track2_queue_wait_ms=100.0, track2_chunk_inference_ms=900.0,
            track2_final_pass_inference_ms=150.0, chunks_analyzed=2,
        )

    async def get_ledger(session_id: str) -> CapabilityLedger:
        return CapabilityLedger(session_id=session_id)

    monkeypatch.setattr(
        router, "_settings",
        SimpleNamespace(track2_scan_timeout_seconds=30.0, max_tool_content_length=300_000),
    )
    monkeypatch.setattr(router, "_scan_semaphore", asyncio.Semaphore(2))
    monkeypatch.setattr(router, "_track2_scan", scan)
    monkeypatch.setattr(router, "_track3_get_ledger", get_ledger)

    messages = [{"role": "tool", "content": "plain tool output", "tool_call_id": "c0"}]
    await router.AgenticFirewall()._handle_egress_scan(
        data={}, messages=messages, session_id="s", start_time=time.monotonic()
    )

    assert len(recorded_events) == 1
    event = recorded_events[0]
    assert event.track2_request_ids == ["rid-1"]
    assert event.track2_scan_latency_ms == [1200.0]
    assert event.track2_chunks_analysed == [2]
    assert event.track2_queue_wait_ms == [100.0]
    assert event.track2_inference_ms == [1050.0]
    assert len(event.t1_queue_wait_ms) == 1 and event.t1_queue_wait_ms[0] is not None


class DuckVerdict(BaseModel):
    """A verdict-shaped object with none of the telemetry fields (B9)."""

    is_malicious: bool
    confidence_score: float = 1.0
    threat_category: str = "TEST"
    reason: str = "duck"
    sanitized_summary: str = "duck summary"
    cache_hit: bool = False


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["ingress_block", "egress_block", "egress_sanitized"])
async def test_verdict_without_telemetry_fields_never_breaks_event(
    recorded_events, monkeypatch, path
):
    """Telemetry must stay inert: a verdict lacking the new fields still
    produces the correct block or sanitize outcome, with None entries."""
    malicious = path != "egress_sanitized"

    async def scan(content: str, ledger: CapabilityLedger) -> DuckVerdict:
        return DuckVerdict(is_malicious=malicious)

    async def no_ledger(session_id: str) -> None:
        return None

    async def build_ledger(session_id: str, content: str) -> CapabilityLedger:
        return CapabilityLedger(session_id=session_id)

    async def get_ledger(session_id: str) -> CapabilityLedger:
        return CapabilityLedger(session_id=session_id)

    async def clean_regex(content: str) -> Any:
        return SimpleNamespace(is_malicious=False, matched_pattern=None)

    monkeypatch.setattr(
        router, "_settings",
        SimpleNamespace(track2_scan_timeout_seconds=30.0, max_tool_content_length=300_000),
    )
    monkeypatch.setattr(router, "_scan_semaphore", asyncio.Semaphore(2))
    monkeypatch.setattr(router, "_track2_scan", scan)
    monkeypatch.setattr(router, "_track3_regex_scan", clean_regex)
    monkeypatch.setattr(router, "_track3_build_ledger", build_ledger)
    firewall = router.AgenticFirewall()

    if path == "ingress_block":
        monkeypatch.setattr(router, "_track3_get_ledger", no_ledger)
        messages = [{"role": "user", "content": "please summarise the quarterly report"}]
        with pytest.raises(FirewallBlockException):
            await firewall._handle_session_ingress(
                data={}, messages=messages, session_id="s", start_time=time.monotonic()
            )
    else:
        monkeypatch.setattr(router, "_track3_get_ledger", get_ledger)
        messages = [{"role": "tool", "content": "plain tool output", "tool_call_id": "c0"}]
        if malicious:
            with pytest.raises(FirewallBlockException):
                await firewall._handle_egress_scan(
                    data={}, messages=messages, session_id="s", start_time=time.monotonic()
                )
        else:
            await firewall._handle_egress_scan(
                data={}, messages=messages, session_id="s", start_time=time.monotonic()
            )
            assert messages[0]["content"] == "[SANITIZED] duck summary"

    assert len(recorded_events) == 1
    event = recorded_events[0]
    assert event.track2_request_ids == [None]
    assert event.track2_scan_latency_ms == [None]
    assert event.track2_chunks_analysed == [None]
    assert event.track2_inference_ms == [None]


@pytest.mark.asyncio
async def test_foreign_safe_verdict_is_not_flipped_to_block(recorded_events, monkeypatch):
    """B9, third shape: a SAFE verdict that is not a pydantic model must stay
    SAFE on egress. Attaching telemetry must not turn it into a block."""

    async def scan(content: str, ledger: CapabilityLedger) -> Any:
        return SimpleNamespace(
            is_malicious=False, confidence_score=0.9, threat_category=None,
            reason="SAFE", sanitized_summary="foreign summary", cache_hit=False,
        )

    async def get_ledger(session_id: str) -> CapabilityLedger:
        return CapabilityLedger(session_id=session_id)

    monkeypatch.setattr(
        router, "_settings",
        SimpleNamespace(track2_scan_timeout_seconds=30.0, max_tool_content_length=300_000),
    )
    monkeypatch.setattr(router, "_scan_semaphore", asyncio.Semaphore(2))
    monkeypatch.setattr(router, "_track2_scan", scan)
    monkeypatch.setattr(router, "_track3_get_ledger", get_ledger)

    messages = [{"role": "tool", "content": "plain tool output", "tool_call_id": "c0"}]
    await router.AgenticFirewall()._handle_egress_scan(
        data={}, messages=messages, session_id="s", start_time=time.monotonic()
    )
    assert messages[0]["content"] == "[SANITIZED] foreign summary"
    assert recorded_events[0].verdict == "SANITIZED"


@pytest.mark.asyncio
async def test_event_uses_t1_wait_when_there_is_no_verdict(recorded_events):
    """An ingress scan that timed out has no verdict; the wait is still logged."""
    await router._emit_firewall_event(
        session_id="s",
        execution_path=router.ExecutionPath.SESSION_INGRESS,
        verdict=router.VerdictType.BLOCKED,
        http_status=403,
        t1_queue_wait_ms=250.0,
    )
    assert recorded_events[0].t1_queue_wait_ms == [250.0]
    assert recorded_events[0].track2_request_ids == []
