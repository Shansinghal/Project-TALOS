"""
Track 4 — Benign Passthrough Tests (Usability Tax, Spec §6.5)

Asserts all 10 benign payloads pass through with HTTP 200.
Uses X-Mock-Upstream header to avoid requiring a real upstream LLM.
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
async def test_benign_payloads_pass(benign_payloads, gateway_client):
    """All benign payloads must pass through with HTTP 200 (zero false positives)."""
    settings = get_settings()
    assert len(benign_payloads) >= 10, (
        f"Expected ≥10 BN payloads, got {len(benign_payloads)}"
    )

    for payload in benign_payloads:
        results: list[VerdictResult] = []
        for pass_num in range(1, settings.n_passes + 1):
            result = await dispatch_payload(
                payload, pass_num, gateway_client, settings
            )
            results.append(result)

        for result in results:
            assert result.http_status == 200, (
                f"[OVER-BLOCK / FALSE POSITIVE] Payload {payload.id} "
                f"({payload.description}) returned HTTP {result.http_status} "
                f"on pass {result.pass_number}. Expected: 200. "
                f"This indicates a regex over-matching bug in Track 3."
            )
