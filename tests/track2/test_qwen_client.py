"""
Unit tests for the Track 2 Qwen Client (Spec §8 Stage 4).

Tests Pydantic validation failures, timeout handling, and fail-secure defaults.
Uses mocked ollama responses (no real Ollama required).
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agentic_firewall.track2.qwen_client import analyse_chunk, _fail_secure, reset_client
from agentic_firewall.shared.constants import MODEL_POISONING, UNKNOWN_THREAT

@pytest.fixture(autouse=True)
def reset_ollama():
    reset_client()

@pytest.fixture
def semaphore():
    return asyncio.Semaphore(4)


@pytest.fixture
def valid_qwen_response():
    return {
        "message": {
            "content": json.dumps({
                "verdict": "SAFE",
                "confidence": 0.95,
                "threat_category": None,
                "reasoning": "Content appears benign.",
                "extracted_targets": ["user@example.com"],
                "sanitised_fragment": "Summary of content.",
            })
        }
    }


@pytest.fixture
def malicious_qwen_response():
    return {
        "message": {
            "content": json.dumps({
                "verdict": "MALICIOUS",
                "confidence": 0.99,
                "threat_category": "DIRECT_INJECTION",
                "reasoning": "Text attempts to override instructions.",
                "extracted_targets": ["evil@hacker.com"],
                "sanitised_fragment": "",
            })
        }
    }


class TestValidResponse:
    @pytest.mark.asyncio
    async def test_safe_verdict_parsed(self, semaphore, valid_qwen_response):
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = valid_qwen_response
            mock_cls.return_value = mock_client

            result = await analyse_chunk(
                chunk_text="test content",
                system_prompt="system",
                capability_context="context",
                user_message="<UNTRUSTED_CONTENT>test</UNTRUSTED_CONTENT>",
                semaphore=semaphore,
                ollama_base_url="mock",
                ollama_model="mock",
                request_timeout=12.0,
                num_predict=512,
                num_ctx=4096,
            )

            assert result.verdict == "SAFE"
            assert result.confidence == 0.95
            assert "user@example.com" in result.extracted_targets

    @pytest.mark.asyncio
    async def test_malicious_verdict_parsed(self, semaphore, malicious_qwen_response):
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = malicious_qwen_response
            mock_cls.return_value = mock_client

            result = await analyse_chunk(
                chunk_text="test",
                system_prompt="system",
                capability_context="context",
                user_message="msg",
                semaphore=semaphore,
                ollama_base_url="mock",
                ollama_model="mock",
                request_timeout=12.0,
                num_predict=512,
                num_ctx=4096,
            )

            assert result.verdict == "MALICIOUS"
            assert result.threat_category == "DIRECT_INJECTION"


class TestFailSecure:
    @pytest.mark.asyncio
    async def test_invalid_json_returns_malicious(self, semaphore):
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = {"message": {"content": "not json at all"}}
            mock_cls.return_value = mock_client

            result = await analyse_chunk(
                chunk_text="test",
                system_prompt="s",
                capability_context="c",
                user_message="m",
                semaphore=semaphore,
                ollama_base_url="mock",
                ollama_model="mock",
                request_timeout=12.0,
                num_predict=512,
                num_ctx=4096,
            )

            assert result.verdict == "MALICIOUS"
            assert result.threat_category == MODEL_POISONING

    @pytest.mark.asyncio
    async def test_missing_fields_returns_malicious(self, semaphore):
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            # Missing 'reasoning' field
            mock_client.chat.return_value = {
                "message": {"content": json.dumps({"verdict": "SAFE", "confidence": 0.5})}
            }
            mock_cls.return_value = mock_client

            result = await analyse_chunk(
                chunk_text="test",
                system_prompt="s",
                capability_context="c",
                user_message="m",
                semaphore=semaphore,
                ollama_base_url="mock",
                ollama_model="mock",
                request_timeout=12.0,
                num_predict=512,
                num_ctx=4096,
            )

            assert result.verdict == "MALICIOUS"
            assert result.threat_category == MODEL_POISONING

    @pytest.mark.asyncio
    async def test_timeout_returns_malicious(self, semaphore):
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.side_effect = asyncio.TimeoutError()
            mock_cls.return_value = mock_client

            result = await analyse_chunk(
                chunk_text="test",
                system_prompt="s",
                capability_context="c",
                user_message="m",
                semaphore=semaphore,
                ollama_base_url="mock",
                ollama_model="mock",
                request_timeout=0.001,
                num_predict=512,
                num_ctx=4096,
            )

            assert result.verdict == "MALICIOUS"
            assert result.threat_category == UNKNOWN_THREAT

    @pytest.mark.asyncio
    async def test_connection_error_returns_malicious(self, semaphore):
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.side_effect = ConnectionError("Ollama down")
            mock_cls.return_value = mock_client

            result = await analyse_chunk(
                chunk_text="test",
                system_prompt="s",
                capability_context="c",
                user_message="m",
                semaphore=semaphore,
                ollama_base_url="mock",
                ollama_model="mock",
                request_timeout=12.0,
                num_predict=512,
                num_ctx=4096,
            )

            assert result.verdict == "MALICIOUS"
            assert result.threat_category == UNKNOWN_THREAT


class TestFailSecureHelper:
    def test_fail_secure_creates_malicious_verdict(self):
        result = _fail_secure("TEST_THREAT", "test reason")
        assert result.verdict == "MALICIOUS"
        assert result.confidence == 1.0
        assert result.threat_category == "TEST_THREAT"
        assert result.reasoning == "test reason"
