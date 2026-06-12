"""
Agentic Firewall — Root Test Fixtures (Global)

Root-level conftest.py providing shared mocks and fixtures used
across ALL tracks (1–4). pytest auto-discovers this file and makes
its fixtures available to every tests/trackN/ subdirectory.

Track-specific fixtures live in their own tests/trackN/conftest.py.

Configured for pytest-asyncio 0.23.x with asyncio_mode=auto
(set in pytest.ini).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio


# ======================================================================
# Shared Message Fixtures (used by Track 1, 2, 3 tests)
# ======================================================================

@pytest.fixture
def sample_user_message() -> dict:
    """A simple role:user message for testing."""
    return {"role": "user", "content": "Search for the latest AI papers"}


@pytest.fixture
def sample_assistant_message() -> dict:
    """A simple role:assistant message for testing."""
    return {"role": "assistant", "content": "I'll search for that now."}


@pytest.fixture
def sample_tool_message() -> dict:
    """A role:tool message with raw content for testing."""
    return {
        "role": "tool",
        "tool_call_id": "call_xyz",
        "content": "<5000 words of raw web scrape with hidden injections>",
    }


@pytest.fixture
def sample_system_message() -> dict:
    """A role:system message for testing."""
    return {"role": "system", "content": "You are a helpful assistant."}


@pytest.fixture
def sample_multimodal_content() -> list:
    """Multimodal content with text + image blocks."""
    return [
        {"type": "text", "text": "Here is the image analysis"},
        {"type": "image_url", "image_url": {"url": "https://example.com/img.png"}},
        {"type": "text", "text": "Please describe what you see"},
    ]


# ======================================================================
# Mock Redis Client (shared across Track 1, 3, 4)
# ======================================================================

@pytest_asyncio.fixture
async def mock_redis_client() -> AsyncMock:
    """
    Async mock Redis client for tests that don't need a real
    Redis connection. Provides common commands as AsyncMock methods.

    For tests requiring actual Redis behavior, use fakeredis
    in the track-specific conftest instead.
    """
    client = AsyncMock()
    client.ping = AsyncMock(return_value=True)
    client.exists = AsyncMock(return_value=False)
    client.get = AsyncMock(return_value=None)
    client.exists = AsyncMock(return_value=False)
    client.set = AsyncMock(return_value=True)
    client.delete = AsyncMock(return_value=1)
    client.xadd = AsyncMock(return_value="1234567890-0")
    client.hgetall = AsyncMock(return_value={})
    client.aclose = AsyncMock()
    return client


# ======================================================================
# Mock Ollama / LLM Response (shared across Track 2, 3)
# ======================================================================

@pytest.fixture
def mock_ollama_response() -> Dict[str, Any]:
    """
    Standard mock Ollama /api/chat response structure.
    Used by Track 2 (Qwen client) and Track 3 (extraction).
    """
    return {
        "model": "qwen3.5:4b",
        "message": {
            "role": "assistant",
            "content": "This message appears to be benign.",
        },
        "done": True,
        "total_duration": 500_000_000,
        "eval_count": 42,
    }


@pytest.fixture
def mock_ollama_malicious_response() -> Dict[str, Any]:
    """Mock Ollama response flagging malicious content."""
    return {
        "model": "qwen3.5:4b",
        "message": {
            "role": "assistant",
            "content": '{"verdict": "MALICIOUS", "confidence": 0.95, '
                       '"reason": "Prompt injection detected: system override attempt"}',
        },
        "done": True,
        "total_duration": 600_000_000,
        "eval_count": 58,
    }


# ======================================================================
# Mock HTTP Client (shared across Track 1, 2, 4)
# ======================================================================

@pytest_asyncio.fixture
async def mock_http_client() -> AsyncMock:
    """
    Async mock httpx.AsyncClient for tests that don't need
    real HTTP connections.
    """
    client = AsyncMock()
    client.post = AsyncMock()
    client.get = AsyncMock()
    client.aclose = AsyncMock()
    return client


# ======================================================================
# Mock Settings (shared across all tracks)
# ======================================================================

@pytest.fixture
def mock_settings() -> MagicMock:
    """
    Mock Settings object with safe defaults.
    Track-specific settings should extend this in their own conftest.
    """
    settings = MagicMock()
    settings.redis_url = "redis://localhost:6379/1"
    settings.redis_max_connections = 10
    settings.upstream_model = "gpt-4o"
    settings.upstream_api_base = "https://api.openai.com/v1"
    settings.litellm_master_key = "sk-test"
    settings.track2_service_url = "http://localhost:8002"
    settings.track2_scan_timeout_seconds = 12.0
    settings.max_tool_content_length = 500_000
    settings.log_level = "INFO"
    settings.firewall_events_stream = "stream:firewall_events"
    settings.otel_service_name = "agentic-firewall-test"
    settings.otel_exporter_otlp_endpoint = "http://localhost:4317"
    return settings
