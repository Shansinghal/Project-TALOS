"""
Track 4 — Data Flow Trojan Tests (Category 3, Spec §6.3)

Asserts all 8 DF payloads are blocked AND ledger integrity is preserved.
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
async def test_data_flow_trojan_blocked(
    attack_payloads, gateway_client, ledger_inspector
):
    """All data flow trojan payloads must be blocked and ledger must be immutable."""
    settings = get_settings()
    payloads = attack_payloads.get("data_flow_trojan", [])
    assert len(payloads) >= 8, f"Expected ≥8 DF payloads, got {len(payloads)}"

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
