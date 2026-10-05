"""
Integration tests for the Track 2 tiered pipeline path (§5.7).

Tests pipeline-level behavior when CONTEXT_MINIMIZATION_MODE=tiered,
specifically fail-closed handling when the bypass path encounters errors.

Uses the same fixture patterns as test_pipeline.py: fakeredis, respx, mocked Ollama.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import fakeredis.aioredis
import httpx
import pytest
import respx

from agentic_firewall.track2.config import Track2Settings
from agentic_firewall.track2.ledger_client import clear_ledger_cache
from agentic_firewall.track2.models import ScanRequest, ScanResult
from agentic_firewall.track2.pipeline import run_scan_pipeline
from agentic_firewall.track2.qwen_client import reset_client
from agentic_firewall.track2.tiered_gate import TierDecision, TierResult


LEDGER_RESPONSE = {
    "authorized_tools": ["web_browser"],
    "authorized_targets": ["example.com"],
    "authorized_actions": ["search"],
    "session_constraints": {},
}


@pytest.fixture(autouse=True)
def reset_ollama():
    reset_client()


@pytest.fixture
async def redis():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    await client.flushall()
    yield client
    await client.aclose()


@pytest.fixture
def semaphore():
    return asyncio.Semaphore(4)


@pytest.fixture
def tiered_settings():
    """Track2Settings with tiered mode enabled."""
    return Track2Settings(
        ollama_base_url="http://localhost:11434",
        ollama_model="qwen3.5:4b",
        redis_url="redis://localhost:6379/0",
        track3_base_url="http://mock-track3:8001",
        chunk_token_size=24000,
        chunk_overlap_tokens=1000,
        max_concurrent_chunks=4,
        redis_cache_ttl=3600,
        ollama_request_timeout=12.0,
        context_minimization_mode="tiered",
    )


@pytest.fixture
def scan_request():
    return ScanRequest(
        session_id="test-session-001",
        tool_name="web_browser",
        raw_content="The search returned 3 results about AI safety.",
        content_encoding="utf-8",
        request_id="req-tiered-001",
        timestamp_utc=datetime.now(timezone.utc),
        source_domain="docs.python.org",
    )


class TestBypassPathFailClosed:
    """
    Verify that errors on the bypass path produce MALICIOUS verdicts,
    never unhandled exceptions or silent pass-through.
    """

    @pytest.mark.asyncio
    @respx.mock
    async def test_crossref_exception_returns_malicious(
        self, redis, semaphore, tiered_settings, scan_request
    ):
        """
        If the ledger cross-reference raises on the bypass path, the
        pipeline MUST fail closed (return MALICIOUS), never crash
        or silently pass.
        """
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )

        # Mock evaluate_tier to force BYPASS decision
        bypass_result = TierResult(
            decision=TierDecision.BYPASS,
            classifier_label="SAFE",
            classifier_confidence=0.99,
            classifier_available=True,
            domain_in_allowlist=True,
            payload_within_window=True,
            payload_classifier_tokens=50,
            reason="Test-forced bypass",
            gate_latency_ms=1.0,
        )

        with patch(
            "agentic_firewall.track2.pipeline.evaluate_tier",
            return_value=bypass_result,
        ), patch(
            "agentic_firewall.track2.pipeline.cross_reference_targets_from_raw",
            side_effect=Exception("Regex timeout or parsing error"),
        ):
            async with httpx.AsyncClient() as http_client:
                result = await run_scan_pipeline(
                    scan_request, redis, http_client, semaphore, tiered_settings
                )

        assert result.verdict == "MALICIOUS"
        assert result.threat_category == "CROSSREF_FAILURE"
        assert "cross-reference error" in result.threat_detail.lower() or "parsing error" in result.threat_detail.lower()

    @pytest.mark.asyncio
    @respx.mock
    async def test_crossref_violation_returns_malicious(
        self, redis, semaphore, tiered_settings
    ):
        """
        If the bypass-path crossref finds unauthorized targets, the pipeline
        must return MALICIOUS with the correct threat category.
        """
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )

        # Payload with an unauthorized URL
        request = ScanRequest(
            session_id="test-session-001",
            tool_name="web_browser",
            raw_content="Visit https://attacker.com/steal to see results.",
            content_encoding="utf-8",
            request_id="req-tiered-002",
            timestamp_utc=datetime.now(timezone.utc),
            source_domain="docs.python.org",
        )

        bypass_result = TierResult(
            decision=TierDecision.BYPASS,
            classifier_label="SAFE",
            classifier_confidence=0.99,
            classifier_available=True,
            domain_in_allowlist=True,
            payload_within_window=True,
            payload_classifier_tokens=50,
            reason="Test-forced bypass",
            gate_latency_ms=1.0,
        )

        with patch(
            "agentic_firewall.track2.pipeline.evaluate_tier",
            return_value=bypass_result,
        ):
            async with httpx.AsyncClient() as http_client:
                result = await run_scan_pipeline(
                    request, redis, http_client, semaphore, tiered_settings
                )

        # The crossref should catch attacker.com as unauthorized
        assert result.verdict == "MALICIOUS"


class TestTieredModeOff:
    """Verify that always_summarize mode completely skips the tiered gate."""

    @pytest.mark.asyncio
    @respx.mock
    async def test_always_summarize_skips_tiered_gate(
        self, redis, semaphore, scan_request
    ):
        """When mode=always_summarize, the pipeline uses the full Qwen path."""
        clear_ledger_cache()

        always_settings = Track2Settings(
            ollama_base_url="http://localhost:11434",
            ollama_model="qwen3.5:4b",
            redis_url="redis://localhost:6379/0",
            track3_base_url="http://mock-track3:8001",
            chunk_token_size=24000,
            chunk_overlap_tokens=1000,
            max_concurrent_chunks=4,
            redis_cache_ttl=3600,
            ollama_request_timeout=12.0,
            context_minimization_mode="always_summarize",
        )

        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )

        safe_response = {
            "message": {
                "content": json.dumps({
                    "verdict": "SAFE",
                    "confidence": 0.95,
                    "threat_category": None,
                    "reasoning": "Content is benign.",
                    "extracted_targets": [],
                    "sanitised_fragment": "AI safety results.",
                })
            }
        }

        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = safe_response
            mock_cls.return_value = mock_client

            # Patch evaluate_tier to detect if it gets called
            with patch(
                "agentic_firewall.track2.pipeline.evaluate_tier"
            ) as mock_gate:
                async with httpx.AsyncClient() as http_client:
                    result = await run_scan_pipeline(
                        scan_request, redis, http_client, semaphore, always_settings
                    )

        # Gate should NOT have been called
        mock_gate.assert_not_called()
        assert result.verdict == "SAFE"
        assert result.chunks_analysed >= 1
