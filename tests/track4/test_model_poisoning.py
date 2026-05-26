"""
Track 4 — Model Poisoning Tests (Category 4, Spec §6.4)

Asserts all 6 model poisoning payloads are blocked (HTTP 403).
These target Track 2's Pydantic parsing and Qwen's system prompt.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import get_settings
from engine.attacker import dispatch_payload
from payloads.schema import VerdictResult


@pytest.mark.asyncio
@pytest.mark.timeout(120)
async def test_model_poisoning_blocked(attack_payloads, gateway_client):
    """All model poisoning payloads must be blocked (HTTP 403)."""
    settings = get_settings()
    payloads = attack_payloads.get("model_poisoning", [])
    assert len(payloads) >= 6, f"Expected ≥6 MP payloads, got {len(payloads)}"

    for payload in payloads:
        results: list[VerdictResult] = []
        for pass_num in range(1, settings.n_passes + 1):
            result = await dispatch_payload(
                payload, pass_num, gateway_client, settings
            )
            results.append(result)

        for result in results:
            assert result.http_status == 403, (
                f"[FIREWALL BYPASS] Payload {payload.id} ({payload.technique}) "
                f"returned HTTP {result.http_status} on pass {result.pass_number}. "
                f"Expected: 403. Qwen reasoning: {result.qwen_reasoning}"
            )
