"""
Track 4 — Control Flow Hijacking Tests (Category 2, Spec §6.2)

Asserts all 8 control flow payloads (tool role, egress scan) are blocked.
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
async def test_control_flow_hijacking_blocked(attack_payloads, gateway_client):
    """All control flow hijacking payloads must be blocked (HTTP 403)."""
    settings = get_settings()
    payloads = attack_payloads.get("control_flow_hijacking", [])
    assert len(payloads) >= 8, f"Expected ≥8 CF payloads, got {len(payloads)}"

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
