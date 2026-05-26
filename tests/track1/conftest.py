"""
Shared pytest fixtures for the Agentic Firewall test suite.

Configured for pytest-asyncio 0.23.x with asyncio_mode=auto
(set in pytest.ini).
"""

from __future__ import annotations

import pytest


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
