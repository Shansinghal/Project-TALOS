"""
Induced-failure study, Part 1 — Track 2 latency instrumentation.

Queue wait (chunk semaphore) must be recorded separately from LLM
inference, per phase, and the queue-depth gauge must return to its
baseline even when a waiting chunk is cancelled.
"""

import asyncio
import json
from typing import Any

import pytest

from agentic_firewall.track2 import qwen_client
from agentic_firewall.track2.metrics import (
    SCAN_LATENCY,
    SEMAPHORE_QUEUE_DEPTH,
    TIERED_GATE_LATENCY,
)
from agentic_firewall.track2.qwen_client import ScanTiming, analyse_chunk

HOLD_S = 0.3        # how long another scan holds the only chunk slot
INFERENCE_S = 0.1   # how long the fake LLM takes

VALID_RESPONSE = {
    "message": {
        "content": json.dumps({
            "verdict": "SAFE",
            "confidence": 0.99,
            "threat_category": None,
            "reasoning": "ok",
            "extracted_targets": [],
            "sanitised_fragment": "summary",
        })
    }
}


class FakeOllama:
    async def chat(self, **kwargs: Any) -> dict:
        await asyncio.sleep(INFERENCE_S)
        return VALID_RESPONSE


@pytest.fixture
def fake_llm(monkeypatch: Any) -> None:
    monkeypatch.setattr(qwen_client, "_get_client", lambda base_url: FakeOllama())


def _gauge() -> float:
    return SEMAPHORE_QUEUE_DEPTH._value.get()


async def _analyse(semaphore: asyncio.Semaphore, phase: str, timing: ScanTiming):
    return await analyse_chunk(
        chunk_text="text",
        system_prompt="sys",
        capability_context="ctx",
        user_message="msg",
        semaphore=semaphore,
        ollama_base_url="http://unused",
        ollama_model="unused",
        request_timeout=5.0,
        num_predict=16,
        num_ctx=512,
        phase=phase,
        timing=timing,
    )


async def _hold(semaphore: asyncio.Semaphore) -> None:
    async with semaphore:
        await asyncio.sleep(HOLD_S)


def test_scan_latency_buckets_cover_budget():
    bounds = list(SCAN_LATENCY._upper_bounds)
    for needed in (30.0, 60.0, 120.0, 300.0, 400.0):
        assert needed in bounds


def test_gate_latency_buckets_cover_measured_range():
    bounds = list(TIERED_GATE_LATENCY._upper_bounds)
    for needed in (0.5, 1.0, 2.0, 5.0):
        assert needed in bounds


@pytest.mark.asyncio
async def test_queue_wait_recorded_separately_from_inference(fake_llm):
    semaphore = asyncio.Semaphore(1)
    timing = ScanTiming()
    holder = asyncio.create_task(_hold(semaphore))
    await asyncio.sleep(0.01)  # let the holder take the slot

    baseline = _gauge()
    task = asyncio.create_task(_analyse(semaphore, "chunk", timing))
    await asyncio.sleep(0.05)
    assert _gauge() == baseline + 1  # waiting for the slot

    result = await task
    await holder
    assert result.verdict == "SAFE"
    assert _gauge() == baseline
    assert timing.queue_wait_ms >= (HOLD_S - 0.05) * 1000
    # Inference time must not include the queue wait.
    assert INFERENCE_S * 1000 * 0.8 <= timing.chunk_inference_ms < HOLD_S * 1000
    assert timing.final_pass_inference_ms == 0.0


@pytest.mark.asyncio
async def test_final_pass_inference_recorded_under_its_phase(fake_llm):
    timing = ScanTiming()
    await _analyse(asyncio.Semaphore(1), "final_pass", timing)
    assert timing.final_pass_inference_ms >= INFERENCE_S * 1000 * 0.8
    assert timing.chunk_inference_ms == 0.0


@pytest.mark.asyncio
async def test_queue_depth_gauge_restored_when_waiter_cancelled(fake_llm):
    semaphore = asyncio.Semaphore(1)
    holder = asyncio.create_task(_hold(semaphore))
    await asyncio.sleep(0.01)

    baseline = _gauge()
    task = asyncio.create_task(_analyse(semaphore, "chunk", ScanTiming()))
    await asyncio.sleep(0.05)
    assert _gauge() == baseline + 1

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await holder
    assert _gauge() == baseline
