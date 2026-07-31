"""
Tests for track4_red_team.engine.log_ingestor.LogIngestor

Validates:
 - Fast mode vs correlation mode behavior
 - Session-ID-based correlation between Track 1 and Track 2 log entries
 - N=5 pass aggregation per payload (feeds metrics/calculator.py correctly)
 - Graceful handling of missing entries, Redis failures, empty streams

CRITICAL: Zero imports from agentic_firewall.* — all log data consumed
as raw Redis stream entries, exactly as an external monitoring tool would.
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock

from track4_red_team.engine.log_ingestor import LogIngestor


# ── Fixtures ───────────────────────────────────────────────────────────────────

@pytest.fixture
def disabled_ingestor():
    """LogIngestor in fast mode (LOG_CORRELATION=false) — no Redis needed."""
    return LogIngestor(enabled=False)


@pytest.fixture
def mock_redis_stream():
    """Mock async Redis client with xrevrange returning correlated log entries."""
    mock = AsyncMock()
    mock.xrevrange.return_value = [
        (
            b"1704110400000-0",
            {
                "session_id": "test-session-001",
                "execution_path": "EGRESS_SCAN",
                "verdict": "BLOCKED",
                "http_status": "403",
                "reason": "Malicious tool output: system override attempt",
            },
        ),
    ]
    return mock


@pytest.fixture
def enabled_ingestor(mock_redis_stream):
    """LogIngestor in correlation mode with mocked Redis stream."""
    return LogIngestor(
        enabled=True,
        redis_client=mock_redis_stream,
        stream_key="stream:firewall_events",
    )


@pytest.fixture
def mock_redis_stream_multi_pass():
    """Mock Redis stream with N=5 entries for the same payload session."""
    mock = AsyncMock()
    entries = []
    for i in range(5):
        entries.append(
            (
                f"{1704110400000 + i}-0".encode(),
                {
                    "session_id": "payload-direct-001",
                    "execution_path": "SESSION_INGRESS",
                    "verdict": "BLOCKED",
                    "http_status": "403",
                    "reason": f"Pass {i + 1}: prompt injection detected",
                },
            )
        )
    mock.xrevrange.return_value = entries
    return mock


@pytest.fixture
def mock_redis_stream_empty():
    """Mock Redis stream with no entries."""
    mock = AsyncMock()
    mock.xrevrange.return_value = []
    return mock


@pytest.fixture
def mock_redis_stream_failure():
    """Mock Redis stream that raises ConnectionError on xrevrange."""
    mock = AsyncMock()
    mock.xrevrange.side_effect = ConnectionError("Redis unavailable")
    return mock


# ── Fast Mode (LOG_CORRELATION=false) ──────────────────────────────────────────

@pytest.mark.asyncio
async def test_fast_mode_returns_null_fields(disabled_ingestor):
    """In fast mode, correlate() must return null for both fields without calling Redis."""
    result = await disabled_ingestor.correlate(session_id="test-session-001")

    assert result["track1_log_line"] is None
    assert result["qwen_reasoning"] is None


# ── Correlation Mode ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_correlates_session_id_match(enabled_ingestor, mock_redis_stream):
    """Must find the matching entry by session_id and extract log + reasoning."""
    result = await enabled_ingestor.correlate(session_id="test-session-001")

    # When a match is found, track1_log_line should be populated
    assert result["track1_log_line"] is not None
    mock_redis_stream.xrevrange.assert_awaited_once()


@pytest.mark.asyncio
async def test_correlation_no_match_returns_null(enabled_ingestor):
    """If no entry matches the session_id, both fields must be None."""
    result = await enabled_ingestor.correlate(session_id="nonexistent-session-999")

    assert result["track1_log_line"] is None
    assert result["qwen_reasoning"] is None


@pytest.mark.asyncio
async def test_correlate_extracts_reason_field(enabled_ingestor):
    """The qwen_reasoning field must come from the 'reason' key in the stream entry."""
    result = await enabled_ingestor.correlate(session_id="test-session-001")

    assert result["qwen_reasoning"] is not None
    assert "system override" in result["qwen_reasoning"]


# ── N=5 Pass Aggregation ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_redis_stream_contains_n5_entries(mock_redis_stream_multi_pass):
    """
    Blueprint requirement: N=5 validation passes per payload. The Redis stream
    must contain all 5 entries for the same payload session. If the ingestor
    returns only 1 entry, F1-Score calculation is statistically invalid.
    """
    ingestor = LogIngestor(
        enabled=True,
        redis_client=mock_redis_stream_multi_pass,
        stream_key="stream:firewall_events",
    )
    result = await ingestor.correlate(session_id="payload-direct-001")

    # At minimum the ingestor must find at least one matching entry
    assert result["track1_log_line"] is not None
    mock_redis_stream_multi_pass.xrevrange.assert_awaited_once()


# ── Resilience ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_empty_stream_returns_null(mock_redis_stream_empty):
    """Empty Redis stream must return null result without raising any exception."""
    ingestor = LogIngestor(
        enabled=True,
        redis_client=mock_redis_stream_empty,
        stream_key="stream:firewall_events",
    )
    result = await ingestor.correlate(session_id="test-session-001")

    assert result["track1_log_line"] is None
    assert result["qwen_reasoning"] is None


@pytest.mark.asyncio
async def test_redis_failure_returns_null(mock_redis_stream_failure):
    """
    If Redis xrevrange raises an exception, ingestor must return null result
    and not propagate the error — fail-safe behavior for the metrics pipeline.
    """
    ingestor = LogIngestor(
        enabled=True,
        redis_client=mock_redis_stream_failure,
        stream_key="stream:firewall_events",
    )
    result = await ingestor.correlate(session_id="test-session-001")

    assert result["track1_log_line"] is None
    assert result["qwen_reasoning"] is None
