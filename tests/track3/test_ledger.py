"""
Track 3 — Ledger Tests

Tests for build, read, tamper protection, and collision detection.
Uses fakeredis + mocked Ollama extraction.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
import fakeredis.aioredis

from agentic_firewall.track3 import redis_client as rc
from agentic_firewall.track3.exceptions import RedisUnavailableError
from agentic_firewall.track3.ledger import (
    build_ledger,
    get_ledger,
    attempt_ledger_write,
    get_authorized_params,
    _ledger_key,
)
from agentic_firewall.track3.schemas import (
    CapabilityLedger,
    LedgerExtractionOutput,
    SecurityEvent,
)


# -----------------------------------------------------------------------
# Fixtures
# -----------------------------------------------------------------------

MOCK_EXTRACTION = LedgerExtractionOutput(
    authorized_tools=["email"],
    authorized_targets=["admin@test.com"],
    authorized_domains=["test.com"],
    authorized_actions=["send"],
    session_constraints={"max_recipients": 3},
    task_objective="Send report",
)


@pytest_asyncio.fixture(autouse=True)
async def setup_redis():
    """Init/teardown fakeredis for each test."""
    fake = fakeredis.aioredis.FakeRedis(decode_responses=True)
    await rc.init_pool(fake)
    yield fake
    await rc.close_pool()


def _mock_extract():
    """Patch extract_ledger_fields to return canned data."""
    return patch(
        "agentic_firewall.track3.ledger.extract_ledger_fields",
        new_callable=AsyncMock,
        return_value=MOCK_EXTRACTION,
    )


# -----------------------------------------------------------------------
# Build Ledger
# -----------------------------------------------------------------------

class TestBuildLedger:
    @pytest.mark.asyncio
    async def test_build_writes_correct_key(self):
        with _mock_extract():
            ledger = await build_ledger("session-1", "Send report to admin")

        assert ledger.session_id == "session-1"
        assert ledger.authorized_tools == ["email"]
        # Verify Redis key exists
        raw = await rc.safe_get(_ledger_key("session-1"))
        assert raw is not None

    @pytest.mark.asyncio
    async def test_ledger_contains_all_fields(self):
        with _mock_extract():
            ledger = await build_ledger("session-2", "test")

        assert ledger.authorized_actions == ["send"]
        assert ledger.session_constraints == {"max_recipients": 3}
        assert ledger.task_objective == "Send report"
        assert ledger.ttl_seconds == 3600

    @pytest.mark.asyncio
    async def test_nx_set_collision_returns_existing(self):
        """Second build_ledger call returns original (idempotent)."""
        with _mock_extract():
            first = await build_ledger("session-3", "first")

        # Modify mock — second extraction would return different data
        different = LedgerExtractionOutput(
            authorized_tools=["search"],
            authorized_targets=[],
            authorized_domains=[],
            authorized_actions=[],
            session_constraints={},
            task_objective="Different",
        )
        with patch(
            "agentic_firewall.track3.ledger.extract_ledger_fields",
            new_callable=AsyncMock,
            return_value=different,
        ):
            second = await build_ledger("session-3", "second")

        # Should return the FIRST ledger (NX prevented overwrite)
        assert second.authorized_tools == ["email"]
        assert second.task_objective == "Send report"


# -----------------------------------------------------------------------
# Get Ledger
# -----------------------------------------------------------------------

class TestGetLedger:
    @pytest.mark.asyncio
    async def test_returns_none_on_miss(self):
        result = await get_ledger("nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_returns_ledger_after_build(self):
        with _mock_extract():
            await build_ledger("session-4", "test")

        result = await get_ledger("session-4")
        assert result is not None
        assert result.session_id == "session-4"

    @pytest.mark.asyncio
    async def test_fails_secure_on_corrupt_json(self, setup_redis):
        """Corrupt Redis value → None, no exception."""
        key = _ledger_key("corrupt")
        await setup_redis.set(key, "not-valid-json{{{")
        result = await get_ledger("corrupt")
        assert result is None


# -----------------------------------------------------------------------
# Frozen Model
# -----------------------------------------------------------------------

class TestFrozenLedger:
    @pytest.mark.asyncio
    async def test_frozen_model_raises_on_mutation(self):
        with _mock_extract():
            ledger = await build_ledger("session-5", "test")

        with pytest.raises(Exception):  # ValidationError
            ledger.authorized_tools = ["hacked"]


# -----------------------------------------------------------------------
# Tamper Attempt
# -----------------------------------------------------------------------

class TestTamperAttempt:
    @pytest.mark.asyncio
    async def test_always_returns_false(self):
        result = await attempt_ledger_write(
            "session-6", {"authorized_tools": ["hacked"]}
        )
        assert result is False

    @pytest.mark.asyncio
    async def test_logs_security_event(self, setup_redis):
        with _mock_extract():
            await build_ledger("session-7", "test")

        await attempt_ledger_write("session-7", {"bad": "data"})

        # Check security events list
        events_key = f"afw:session:session-7:events"
        events_raw = await setup_redis.lrange(events_key, 0, -1)
        assert len(events_raw) > 0
        event = SecurityEvent.model_validate_json(events_raw[0])
        assert event.event_type == "LEDGER_TAMPER_ATTEMPT"


# -----------------------------------------------------------------------
# get_authorized_params
# -----------------------------------------------------------------------

class TestGetAuthorizedParams:
    @pytest.mark.asyncio
    async def test_returns_none_on_miss(self):
        result = await get_authorized_params("nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_returns_dict_with_all_keys(self):
        with _mock_extract():
            await build_ledger("session-8", "test")

        result = await get_authorized_params("session-8")
        assert result is not None
        assert "authorized_tools" in result
        assert "authorized_targets" in result
        assert "authorized_domains" in result
        assert "authorized_actions" in result

    @pytest.mark.asyncio
    async def test_includes_actions(self):
        with _mock_extract():
            await build_ledger("session-9", "test")

        result = await get_authorized_params("session-9")
        assert result["authorized_actions"] == ["send"]
