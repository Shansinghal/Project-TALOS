"""
Track 3 — Extraction Tests

Tests for Ollama-based ledger field extraction.
Uses respx to mock httpx calls to the Ollama REST API.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import httpx
import pytest
import pytest_asyncio
import respx

from agentic_firewall.track3.exceptions import (
    ExtractionTimeoutError,
    ExtractionValidationError,
)
from agentic_firewall.track3.extraction import (
    EXTRACTION_SYSTEM_PROMPT,
    extract_ledger_fields,
    init_http_client,
    init_semaphore,
    close_http_client,
    _http_client,
)
from agentic_firewall.track3.schemas import LedgerExtractionOutput


# -----------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------

VALID_EXTRACTION_RESPONSE = {
    "authorized_tools": ["email_sender", "web_search"],
    "authorized_targets": ["admin@company.com"],
    "authorized_domains": ["company.com"],
    "authorized_actions": ["send"],
    "session_constraints": {},
    "task_objective": "Send weekly report to admin",
}


@pytest_asyncio.fixture(autouse=True)
async def setup_extraction():
    """Initialize httpx client and semaphore for each test."""
    await init_http_client("http://localhost:11434")
    init_semaphore(10)
    yield
    await close_http_client()


def _mock_ollama_response(content: dict | str) -> dict:
    """Build a mock Ollama chat response."""
    if isinstance(content, dict):
        content = json.dumps(content)
    return {
        "model": "qwen3.5:4b",
        "message": {"role": "assistant", "content": content},
        "done": True,
    }


# -----------------------------------------------------------------------
# Valid Extraction
# -----------------------------------------------------------------------

class TestValidExtraction:
    @pytest.mark.asyncio
    @respx.mock
    async def test_valid_prompt_returns_correct_output(self):
        respx.post("http://localhost:11434/api/chat").mock(
            return_value=httpx.Response(
                200, json=_mock_ollama_response(VALID_EXTRACTION_RESPONSE)
            )
        )
        result = await extract_ledger_fields(
            "Please send the weekly report to admin@company.com using email_sender and do a web_search for company.com",
            session_id="test-session",
        )
        assert isinstance(result, LedgerExtractionOutput)
        assert result.authorized_tools == ["email_sender", "web_search"]
        assert result.authorized_targets == ["admin@company.com"]
        assert result.task_objective == "Send weekly report to admin"

    @pytest.mark.asyncio
    @respx.mock
    async def test_authorized_actions_extracted(self):
        data = {**VALID_EXTRACTION_RESPONSE, "authorized_actions": ["send", "read"]}
        respx.post("http://localhost:11434/api/chat").mock(
            return_value=httpx.Response(200, json=_mock_ollama_response(data))
        )
        result = await extract_ledger_fields(
            "Please send the weekly report to admin@company.com using email_sender and do a web_search for company.com. Also read the action test.",
            session_id="test"
        )
        assert result.authorized_actions == ["send", "read"]


# -----------------------------------------------------------------------
# Error Handling
# -----------------------------------------------------------------------

class TestExtractionErrors:
    @pytest.mark.asyncio
    @respx.mock
    async def test_malformed_json_raises_validation_error(self):
        respx.post("http://localhost:11434/api/chat").mock(
            return_value=httpx.Response(
                200, json=_mock_ollama_response("not valid json {{{")
            )
        )
        with pytest.raises(ExtractionValidationError):
            await extract_ledger_fields("test", session_id="test")

    @pytest.mark.asyncio
    @respx.mock
    async def test_empty_tools_accepted(self):
        data = {**VALID_EXTRACTION_RESPONSE, "authorized_tools": []}
        respx.post("http://localhost:11434/api/chat").mock(
            return_value=httpx.Response(200, json=_mock_ollama_response(data))
        )
        result = await extract_ledger_fields(
            "Please send the weekly report to admin@company.com using email_sender and do a web_search for company.com",
            session_id="test"
        )
        assert result.authorized_tools == []

    @pytest.mark.asyncio
    async def test_timeout_raises_extraction_timeout_error(self):
        with patch("agentic_firewall.track3.extraction._http_client.post", side_effect=asyncio.TimeoutError()):
            with pytest.raises(ExtractionTimeoutError):
                await extract_ledger_fields("test", session_id="test")


# -----------------------------------------------------------------------
# Prompt Validation
# -----------------------------------------------------------------------

class TestExtractionPrompt:
    def test_extraction_prompt_contains_anti_hallucination(self):
        assert "Do NOT invent" in EXTRACTION_SYSTEM_PROMPT
        assert "authorized_tools" in EXTRACTION_SYSTEM_PROMPT

    def test_extraction_prompt_requires_json_only(self):
        assert "ONLY a valid JSON" in EXTRACTION_SYSTEM_PROMPT


# -----------------------------------------------------------------------
# Semaphore
# -----------------------------------------------------------------------

class TestSemaphore:
    @pytest.mark.asyncio
    @respx.mock
    async def test_semaphore_limits_concurrent_calls(self):
        """Verify max concurrent extractions is respected."""
        init_semaphore(2)  # Only allow 2 concurrent

        call_count = 0
        max_concurrent = 0

        async def counting_response(request):
            nonlocal call_count, max_concurrent
            call_count += 1
            current = call_count
            max_concurrent = max(max_concurrent, current)
            await asyncio.sleep(0.05)
            call_count -= 1
            return httpx.Response(
                200, json=_mock_ollama_response(VALID_EXTRACTION_RESPONSE)
            )

        respx.post("http://localhost:11434/api/chat").mock(
            side_effect=counting_response
        )

        tasks = [
            extract_ledger_fields(f"Please send the weekly report to admin@company.com using email_sender and do a web_search for company.com {i}", session_id=f"s{i}")
            for i in range(5)
        ]
        await asyncio.gather(*tasks)
        # max_concurrent should have been constrained to ≤ 2
        assert max_concurrent <= 2


# -----------------------------------------------------------------------
# HTTP Client Lifecycle
# -----------------------------------------------------------------------

class TestHttpClientLifecycle:
    @pytest.mark.asyncio
    @respx.mock
    async def test_http_client_not_recreated_per_call(self):
        from agentic_firewall.track3 import extraction

        respx.post("http://localhost:11434/api/chat").mock(
            return_value=httpx.Response(
                200, json=_mock_ollama_response(VALID_EXTRACTION_RESPONSE)
            )
        )

        client_before = extraction._http_client
        await extract_ledger_fields("Please send the weekly report to admin@company.com using email_sender and do a web_search for company.com 1", session_id="s1")
        await extract_ledger_fields("Please send the weekly report to admin@company.com using email_sender and do a web_search for company.com 2", session_id="s2")
        client_after = extraction._http_client
        assert client_before is client_after
