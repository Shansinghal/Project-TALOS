"""
Tests for Track 1: AgenticFirewall LiteLLM router (router.py).

Coverage:
 - Session Ingress:     First user message → Ledger build + Track 2 scan
 - Fast Path:           Internal dialogue → Track 3 regex only
 - Egress Scan:         role:tool payload → Track 2 quarantine
 - Context Minimization: Safe egress → raw output replaced with summary
 - Resilience:          Malformed, multimodal, timeout, Redis failure

All tests use AsyncMock — no live services required.
The router's dependency injection via configure() makes mocking straightforward.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from agentic_firewall.track1.models import (
    CapabilityLedger,
    RegexVerdict,
    ScanVerdict,
)
from agentic_firewall.track1 import router


# ── Session Ingress ────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ingress_builds_ledger_then_scans(
    configured_router, ingress_payload, mock_track3_ledger_build, mock_track2_safe
):
    """First user message must call ledger build BEFORE Track 2 scan."""
    # Reconfigure with explicit mocks to assert call order
    router._track3_build_ledger = mock_track3_ledger_build
    router._track3_get_ledger = AsyncMock(return_value=None)
    router._track2_scan = mock_track2_safe

    await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=ingress_payload, call_type="completion"
    )

    mock_track3_ledger_build.assert_awaited_once()
    mock_track2_safe.assert_awaited_once()


@pytest.mark.asyncio
async def test_ingress_safe_verdict_allows_passthrough(
    configured_router, ingress_payload, mock_track2_safe
):
    """Safe verdict on ingress must allow the payload to proceed upstream."""
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(return_value=None)

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=ingress_payload, call_type="completion"
    )

    # Router returns the data dict on success (not None, not exception)
    assert result is not None
    assert "messages" in result


@pytest.mark.asyncio
async def test_ingress_malicious_verdict_raises_403(
    configured_router, ingress_payload, mock_track2_malicious
):
    """Malicious verdict on ingress must raise HTTPException with status_code=403."""
    router._track2_scan = mock_track2_malicious
    router._track3_get_ledger = AsyncMock(return_value=None)

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=ingress_payload, call_type="completion"
        )
    assert exc_info.value.status_code == 403


# ── Fast Path ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fast_path_skips_track2(
    configured_router, internal_chat_payload, mock_track2_safe, mock_track3_regex_scan_clean
):
    """Internal agent dialogue must NOT call Track 2 semantic scan."""
    # Mark session as existing so classifier routes to FAST_PATH
    router._redis_client = AsyncMock()
    router._redis_client.exists = AsyncMock(return_value=True)
    router._track3_regex_scan = mock_track3_regex_scan_clean
    track2_spy = AsyncMock()
    router._track2_scan = track2_spy

    await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None,
        data=internal_chat_payload, call_type="completion"
    )

    track2_spy.assert_not_awaited()


@pytest.mark.asyncio
async def test_fast_path_clean_message_passes(
    configured_router, internal_chat_payload, mock_track3_regex_scan_clean
):
    """Clean internal message must pass the heuristic sweep without blocking."""
    router._redis_client = AsyncMock()
    router._redis_client.exists = AsyncMock(return_value=True)
    router._track3_regex_scan = mock_track3_regex_scan_clean

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None,
        data=internal_chat_payload, call_type="completion"
    )

    assert result is not None


@pytest.mark.asyncio
async def test_fast_path_jailbreak_syntax_raises_403(
    configured_router, jailbreak_internal_payload, mock_track3_regex_scan_hit
):
    """Hardcoded jailbreak syntax in internal chat must trigger 403 via Track 3 regex."""
    router._redis_client = AsyncMock()
    router._redis_client.exists = AsyncMock(return_value=True)
    router._track3_regex_scan = mock_track3_regex_scan_hit

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=jailbreak_internal_payload, call_type="completion"
        )
    assert exc_info.value.status_code == 403


# ── Egress Scan ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_egress_tool_output_routes_to_track2(
    configured_router, tool_payload, mock_track2_safe
):
    """role:tool payload must be intercepted and forwarded to Track 2 quarantine scan."""
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=tool_payload, call_type="completion"
    )

    mock_track2_safe.assert_awaited()


@pytest.mark.asyncio
async def test_egress_safe_verdict_allows_passthrough(
    configured_router, tool_payload, mock_track2_safe
):
    """Safe tool output verdict must allow the (minimized) payload to proceed."""
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=tool_payload, call_type="completion"
    )

    assert result is not None


@pytest.mark.asyncio
async def test_egress_malicious_tool_output_raises_403(
    configured_router, tool_payload, mock_track2_malicious
):
    """Malicious tool output must immediately raise HTTPException 403."""
    router._track2_scan = mock_track2_malicious
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=tool_payload, call_type="completion"
        )
    assert exc_info.value.status_code == 403


# ── Context Minimization ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_context_minimization_strips_raw_tool_output(
    configured_router, tool_payload, mock_track2_safe
):
    """
    After a safe egress verdict, the raw tool text in the JSON payload must be
    replaced with Track 2's sanitized summary. Raw content must NOT reach the
    upstream LLM context window.
    """
    original_tool_content = tool_payload["messages"][1]["content"]
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=tool_payload, call_type="completion"
    )

    # After context minimization, tool message content should differ from original
    tool_msg = result["messages"][1]
    assert tool_msg["content"] != original_tool_content


@pytest.mark.asyncio
async def test_context_minimization_summary_is_track2_output(
    configured_router, tool_payload, mock_track2_safe
):
    """The replacement content must contain the summary returned by Track 2."""
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=tool_payload, call_type="completion"
    )

    tool_msg = result["messages"][1]
    # The sanitized summary from mock_track2_safe is embedded in the replacement
    assert "Safe content" in tool_msg["content"] or "no injection" in tool_msg["content"]


# ── Resilience ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_malformed_payload_handled_gracefully(configured_router, malformed_payload):
    """
    Non-standard JSON schema (messages: None) must be caught by isinstance() checks.
    Must NOT raise an unhandled exception that crashes the Uvicorn event loop.
    """
    # Should either handle gracefully or raise HTTPException, never an unhandled crash
    try:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=malformed_payload, call_type="completion"
        )
    except HTTPException:
        pass  # Controlled rejection is acceptable
    except Exception as exc:
        pytest.fail(
            f"Router crashed with unhandled {type(exc).__name__}: {exc}. "
            f"This would kill the Uvicorn event loop in production."
        )


@pytest.mark.asyncio
async def test_multimodal_autogen_payload_handled_gracefully(
    configured_router, multimodal_autogen_payload
):
    """
    Nested content blocks from AutoGen/LangGraph agent frameworks must be handled
    via isinstance() type checks — no DoS crash on non-standard schemas.
    Blueprint ref: 'Malformed Payload Resilience' under Track 1 Architectural Hardening.
    """
    router._track3_get_ledger = AsyncMock(return_value=None)

    try:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=multimodal_autogen_payload, call_type="completion"
        )
    except HTTPException:
        pass  # Controlled rejection is acceptable
    except Exception as exc:
        pytest.fail(
            f"Router crashed with unhandled {type(exc).__name__}: {exc}. "
            f"Multimodal payloads must be handled gracefully."
        )


@pytest.mark.asyncio
async def test_track2_timeout_triggers_fail_secure_403(
    configured_router, tool_payload, mock_track2_timeout
):
    """
    If Track 2 Qwen inference exceeds 12s, the router must default to blocked state
    (fail-secure 403) — never allow an unscanned payload through.
    """
    router._track2_scan = mock_track2_timeout
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=tool_payload, call_type="completion"
        )
    assert exc_info.value.status_code == 403


@pytest.mark.asyncio
async def test_redis_unavailable_returns_503(
    configured_router, ingress_payload
):
    """
    If Redis is unreachable at Session Ingress (cannot build Capability Ledger),
    the router must return 503 Service Unavailable — not silently proceed.
    """
    router._track3_build_ledger = AsyncMock(
        side_effect=ConnectionError("Redis connection refused")
    )
    router._track3_get_ledger = AsyncMock(
        side_effect=ConnectionError("Redis connection refused")
    )

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=ingress_payload, call_type="completion"
        )
    assert exc_info.value.status_code == 503


# ── Phase 3: Missing Test Coverage (Spec §10.4, §10.7, §10.10, §10.1) ─────

@pytest.mark.asyncio
async def test_oversized_tool_content_truncated(
    configured_router, mock_track2_safe
):
    """
    Tool content exceeding MAX_TOOL_CONTENT_LENGTH must be truncated
    with a [TRUNCATED BY FIREWALL] sentinel before Track 2 scan (§10.7).
    """
    # Create a payload with oversized tool content (exceeds default 500_000)
    oversized_content = "x" * 600_000
    payload = {
        "messages": [
            {"role": "user", "content": "Fetch data"},
            {"role": "tool", "tool_call_id": "call_big",
             "content": oversized_content},
        ],
        "metadata": {"headers": {}},
    }
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )
    # Set a lower limit for testing
    router._settings.max_tool_content_length = 500_000

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=payload, call_type="completion"
    )

    # Track 2 should have been called with truncated content
    mock_track2_safe.assert_awaited_once()
    call_kwargs = mock_track2_safe.call_args
    scanned_content = call_kwargs.kwargs.get("content", call_kwargs.args[0] if call_kwargs.args else "")
    assert len(scanned_content) <= 500_000 + 100  # truncated + sentinel
    assert result is not None


@pytest.mark.asyncio
async def test_schema_violation_from_track2_triggers_403(
    configured_router, tool_payload
):
    """
    If Track 2 returns a response that fails Pydantic validation,
    the router must fail-secure with HTTP 403 (§10.4).
    """
    from pydantic import ValidationError as PydanticValidationError

    mock_broken_track2 = AsyncMock()
    mock_broken_track2.side_effect = PydanticValidationError.from_exception_data(
        title="ScanVerdict",
        line_errors=[{
            "type": "missing",
            "loc": ("is_malicious",),
            "msg": "Field required",
            "input": {},
        }],
    )
    router._track2_scan = mock_broken_track2
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=tool_payload, call_type="completion"
        )
    assert exc_info.value.status_code == 403


@pytest.mark.asyncio
async def test_replay_attack_existing_ledger_skips_build(
    configured_router, ingress_payload, mock_track2_safe
):
    """
    If a Capability Ledger already exists for this session_id,
    the router must skip build_capability_ledger() and reuse the
    existing ledger (§10.10 — replay attack guard).
    """
    existing_ledger = CapabilityLedger(
        session_id="test-session-001",
        authorized_tools=["email"],
        authorized_targets=["admin@domain.com"],
    )
    router._track3_get_ledger = AsyncMock(return_value=existing_ledger)
    build_mock = AsyncMock()
    router._track3_build_ledger = build_mock
    router._track2_scan = mock_track2_safe

    await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None,
        data=ingress_payload, call_type="completion"
    )

    # Build should NOT have been called — existing ledger reused
    build_mock.assert_not_awaited()
    # Track 2 scan should still run with the existing ledger
    mock_track2_safe.assert_awaited_once()


@pytest.mark.asyncio
async def test_empty_tool_content_handled_gracefully(
    configured_router, mock_track2_safe
):
    """
    A tool message with content: null must not crash the router.
    It should be marked as safe with no scan required (§10.1).
    """
    payload = {
        "messages": [
            {"role": "user", "content": "Get the file"},
            {"role": "tool", "tool_call_id": "call_empty", "content": None},
        ],
        "metadata": {"headers": {}},
    }
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=payload, call_type="completion"
    )

    # Should succeed without Track 2 being called (null content = no threat)
    assert result is not None
    mock_track2_safe.assert_not_awaited()


@pytest.mark.asyncio
async def test_multiple_tool_messages_fail_fast_on_first_malicious(
    configured_router, mock_track2_malicious
):
    """
    With multiple tool messages, the router must stop scanning after
    the first malicious verdict (§10.6 fail-fast principle).
    """
    payload = {
        "messages": [
            {"role": "user", "content": "Do the thing"},
            {"role": "tool", "tool_call_id": "call_1", "content": "Tool A output"},
            {"role": "tool", "tool_call_id": "call_2", "content": "Tool B output"},
            {"role": "tool", "tool_call_id": "call_3", "content": "Tool C output"},
        ],
        "metadata": {"headers": {}},
    }
    router._track2_scan = mock_track2_malicious
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    with pytest.raises(HTTPException) as exc_info:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=payload, call_type="completion"
        )
    assert exc_info.value.status_code == 403

    # Only up to 2 tool messages should have been scanned (fail-fast with bounded concurrency)
    assert mock_track2_malicious.await_count <= 2


@pytest.mark.asyncio
async def test_messages_none_handled_gracefully(configured_router):
    """
    data["messages"] set to None must not crash with TypeError.
    This is a DoS prevention check (§10.1).
    """
    payload = {"messages": None, "metadata": {"headers": {}}}

    try:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=payload, call_type="completion"
        )
    except HTTPException:
        pass  # Controlled rejection is acceptable
    except Exception as exc:
        pytest.fail(
            f"Router crashed with unhandled {type(exc).__name__}: {exc}. "
            f"messages=None must be handled gracefully."
        )


@pytest.mark.asyncio
async def test_messages_not_a_list_handled_gracefully(configured_router):
    """
    data["messages"] set to a non-list type must not crash (§10.1).
    """
    payload = {"messages": "not a list", "metadata": {"headers": {}}}

    try:
        await configured_router.async_pre_call_hook(
            user_api_key_dict={}, cache=None,
            data=payload, call_type="completion"
        )
    except HTTPException:
        pass
    except Exception as exc:
        pytest.fail(
            f"Router crashed with {type(exc).__name__}: {exc}."
        )


@pytest.mark.asyncio
async def test_post_call_success_hook_logs_event(configured_router):
    """
    async_log_success_event must not raise any exception (§7).
    """
    await configured_router.async_log_success_event(
        kwargs={"call_type": "completion", "model": "gpt-4o"},
        response_obj={"choices": []},
        start_time=1000.0,
        end_time=1001.5,
    )
    # No exception = pass


@pytest.mark.asyncio
async def test_post_call_failure_hook_logs_event(configured_router):
    """
    async_log_failure_event must not raise any exception (§7).
    """
    await configured_router.async_log_failure_event(
        kwargs={"call_type": "completion", "model": "gpt-4o"},
        response_obj=None,
        exception=HTTPException(status_code=403, detail="blocked"),
        start_time=1000.0,
        end_time=1001.2,
    )
    # No exception = pass


@pytest.mark.asyncio
async def test_context_minimization_preserves_tool_call_id_on_egress(
    configured_router, mock_track2_safe
):
    """
    After context minimization, tool_call_id and role must be preserved
    while content is replaced with sanitized summary (§8).
    """
    payload = {
        "messages": [
            {"role": "user", "content": "Get results"},
            {"role": "tool", "tool_call_id": "call_preserve_me",
             "name": "web_search",
             "content": "Raw scraped data with hidden injection patterns"},
        ],
        "metadata": {"headers": {}},
    }
    router._track2_scan = mock_track2_safe
    router._track3_get_ledger = AsyncMock(
        return_value=CapabilityLedger(session_id="test-session-001")
    )

    result = await configured_router.async_pre_call_hook(
        user_api_key_dict={}, cache=None, data=payload, call_type="completion"
    )

    tool_msg = result["messages"][1]
    assert tool_msg["tool_call_id"] == "call_preserve_me"
    assert tool_msg["role"] == "tool"
    assert tool_msg["name"] == "web_search"
    assert "[SANITIZED]" in tool_msg["content"]
    assert "Raw scraped data" not in tool_msg["content"]

