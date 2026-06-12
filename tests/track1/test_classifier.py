"""
Unit tests for the Trust Boundary Classifier (Spec §5, §10.1, §10.8).

Tests all three classification rules, priority ordering, and edge cases
for malformed/multimodal payloads and system message exclusion.
"""

from __future__ import annotations

from agentic_firewall.track1.classifier import (
    classify_trust_boundary,
    extract_content_as_string,
    extract_latest_message_content,
    extract_session_id,
    extract_tool_messages,
)
from agentic_firewall.track1.models import ExecutionPath


# ======================================================================
# Rule 1: EGRESS_SCAN — any tool message present
# ======================================================================

class TestRule1EgressScan:
    """Rule 1: If any message has role == 'tool' → EGRESS_SCAN."""

    def test_single_tool_message(self, sample_tool_message):
        result = classify_trust_boundary([sample_tool_message], is_new_session=False)
        assert result == ExecutionPath.EGRESS_SCAN

    def test_tool_with_user_messages(self, sample_user_message, sample_tool_message):
        """Tool messages take priority over user messages."""
        messages = [sample_user_message, sample_tool_message]
        result = classify_trust_boundary(messages, is_new_session=True)
        assert result == ExecutionPath.EGRESS_SCAN

    def test_tool_with_assistant_and_system(
        self, sample_system_message, sample_assistant_message, sample_tool_message
    ):
        messages = [sample_system_message, sample_assistant_message, sample_tool_message]
        result = classify_trust_boundary(messages, is_new_session=False)
        assert result == ExecutionPath.EGRESS_SCAN

    def test_multiple_tool_messages(self, sample_tool_message):
        messages = [sample_tool_message, sample_tool_message]
        result = classify_trust_boundary(messages, is_new_session=False)
        assert result == ExecutionPath.EGRESS_SCAN


# ======================================================================
# Rule 2: SESSION_INGRESS — single user message, new session
# ======================================================================

class TestRule2SessionIngress:
    """Rule 2: Exactly one user message + new session → SESSION_INGRESS."""

    def test_single_user_new_session(self, sample_user_message):
        result = classify_trust_boundary([sample_user_message], is_new_session=True)
        assert result == ExecutionPath.SESSION_INGRESS

    def test_single_user_existing_session(self, sample_user_message):
        """Existing session → FAST_PATH, not SESSION_INGRESS."""
        result = classify_trust_boundary([sample_user_message], is_new_session=False)
        assert result == ExecutionPath.FAST_PATH

    def test_single_user_with_system_new_session(
        self, sample_system_message, sample_user_message
    ):
        """System messages are excluded from count → still SESSION_INGRESS."""
        messages = [sample_system_message, sample_user_message]
        result = classify_trust_boundary(messages, is_new_session=True)
        assert result == ExecutionPath.SESSION_INGRESS

    def test_two_user_messages_new_session(self, sample_user_message):
        """Multiple user messages → FAST_PATH even if new session."""
        messages = [sample_user_message, sample_user_message]
        result = classify_trust_boundary(messages, is_new_session=True)
        assert result == ExecutionPath.FAST_PATH


# ======================================================================
# Rule 3: FAST_PATH — default
# ======================================================================

class TestRule3FastPath:
    """Rule 3: Default path for user/assistant/system messages."""

    def test_user_assistant_conversation(
        self, sample_user_message, sample_assistant_message
    ):
        messages = [sample_user_message, sample_assistant_message]
        result = classify_trust_boundary(messages, is_new_session=False)
        assert result == ExecutionPath.FAST_PATH

    def test_multiple_turns(
        self, sample_user_message, sample_assistant_message
    ):
        messages = [
            sample_user_message,
            sample_assistant_message,
            {"role": "user", "content": "Tell me more"},
        ]
        result = classify_trust_boundary(messages, is_new_session=False)
        assert result == ExecutionPath.FAST_PATH

    def test_system_only(self, sample_system_message):
        result = classify_trust_boundary([sample_system_message], is_new_session=False)
        assert result == ExecutionPath.FAST_PATH


# ======================================================================
# Edge Cases
# ======================================================================

class TestEdgeCases:
    """Edge cases from Spec §10.1, §10.8."""

    def test_empty_messages_list(self):
        result = classify_trust_boundary([], is_new_session=True)
        assert result == ExecutionPath.FAST_PATH

    def test_priority_tool_over_session_ingress(self, sample_user_message, sample_tool_message):
        """Tool presence always wins, even with new session conditions."""
        messages = [sample_user_message, sample_tool_message]
        result = classify_trust_boundary(messages, is_new_session=True)
        assert result == ExecutionPath.EGRESS_SCAN


# ======================================================================
# Content Extraction (Spec §10.1)
# ======================================================================

class TestExtractContentAsString:
    """Tests for multimodal/malformed content handling."""

    def test_string_content(self):
        assert extract_content_as_string("Hello world") == "Hello world"

    def test_none_content(self):
        assert extract_content_as_string(None) is None

    def test_empty_string(self):
        assert extract_content_as_string("") is None

    def test_whitespace_string(self):
        assert extract_content_as_string("   ") is None

    def test_list_with_text_blocks(self, sample_multimodal_content):
        result = extract_content_as_string(sample_multimodal_content)
        assert "Here is the image analysis" in result
        assert "Please describe what you see" in result

    def test_list_with_no_text_blocks(self):
        content = [{"type": "image_url", "image_url": {"url": "x"}}]
        assert extract_content_as_string(content) is None

    def test_dict_content(self):
        """Unexpected dict schema → returns None (§10.1)."""
        assert extract_content_as_string({"unexpected": "schema"}) is None

    def test_integer_content(self):
        """Unknown type → best-effort str() conversion."""
        result = extract_content_as_string(42)
        assert result == "42"


# ======================================================================
# Session ID Extraction (Spec §5, §10.2)
# ======================================================================

class TestExtractSessionId:
    """Tests for the 3-level session ID fallback chain."""

    def test_header_present(self, sample_user_message):
        session_id, derived = extract_session_id(
            {"x-session-id": "my-session-123"}, [sample_user_message]
        )
        assert session_id == "my-session-123"
        assert derived is False

    def test_sha256_fallback(self, sample_user_message):
        session_id, derived = extract_session_id({}, [sample_user_message])
        assert derived is True
        assert len(session_id) == 64  # SHA-256 hex digest

    def test_uuid4_fallback(self):
        """No header, no user message → UUID4."""
        session_id, derived = extract_session_id({}, [])
        assert derived is True
        assert len(session_id) == 36  # UUID4 format

    def test_empty_header_ignored(self, sample_user_message):
        session_id, derived = extract_session_id(
            {"x-session-id": ""}, [sample_user_message]
        )
        assert derived is True  # Empty header → fallback

    def test_case_insensitive_header(self, sample_user_message):
        session_id, derived = extract_session_id(
            {"X-Session-ID": "upper-case-id"}, [sample_user_message]
        )
        assert session_id == "upper-case-id"
        assert derived is False


# ======================================================================
# Tool Message Extraction
# ======================================================================

class TestExtractToolMessages:
    """Tests for extract_tool_messages helper."""

    def test_extracts_tool_messages(self, sample_user_message, sample_tool_message):
        messages = [sample_user_message, sample_tool_message]
        tools = extract_tool_messages(messages)
        assert len(tools) == 1
        assert tools[0]["role"] == "tool"

    def test_no_tool_messages(self, sample_user_message):
        tools = extract_tool_messages([sample_user_message])
        assert tools == []

    def test_multiple_tool_messages(self, sample_tool_message):
        messages = [sample_tool_message, sample_tool_message]
        tools = extract_tool_messages(messages)
        assert len(tools) == 2


# ======================================================================
# Latest Message Content (Spec §10.8 — system exclusion)
# ======================================================================

class TestExtractLatestMessageContent:
    """System messages must be excluded from latest content extraction."""

    def test_skips_system_messages(self, sample_system_message, sample_user_message):
        messages = [sample_user_message, sample_system_message]
        # The last non-system message is the user message
        result = extract_latest_message_content(messages)
        assert result == sample_user_message["content"]

    def test_returns_last_user_content(self):
        messages = [
            {"role": "user", "content": "first"},
            {"role": "assistant", "content": "response"},
            {"role": "user", "content": "second"},
        ]
        result = extract_latest_message_content(messages)
        assert result == "second"


# ======================================================================
# Session ID Validation Edge Cases (Spec §10.2)
# ======================================================================

class TestSessionIdValidation:
    """Additional edge case tests for session ID derivation."""

    def test_oversized_session_id_rejected(self, sample_user_message):
        """Session ID > 256 chars in header must be rejected → fallback (§10.2)."""
        long_id = "x" * 300
        session_id, derived = extract_session_id(
            {"x-session-id": long_id}, [sample_user_message]
        )
        assert derived is True  # Oversized header rejected → fallback used
        assert session_id != long_id

    def test_session_id_with_special_chars(self, sample_user_message):
        """Valid UTF-8 session IDs with special chars should be accepted."""
        session_id, derived = extract_session_id(
            {"x-session-id": "session-αβγ-δεζ-123"}, [sample_user_message]
        )
        assert session_id == "session-αβγ-δεζ-123"
        assert derived is False


# ======================================================================
# Redis Key Format (Track 1 ↔ Track 3 alignment)
# ======================================================================

class TestRedisKeyAlignment:
    """Verify Track 1 uses the same Redis key format as Track 3."""

    def test_build_ledger_key_matches_track3_format(self):
        """Router's _build_ledger_key must produce the same key as Track 3."""
        from agentic_firewall.track1.router import _build_ledger_key
        from agentic_firewall.shared.constants import (
            TRACK3_SESSION_PREFIX,
            TRACK3_LEDGER_SUFFIX,
        )

        session_id = "test-session-abc-123"
        expected = f"{TRACK3_SESSION_PREFIX}{session_id}{TRACK3_LEDGER_SUFFIX}"
        assert _build_ledger_key(session_id) == expected
        assert _build_ledger_key(session_id) == f"afw:session:{session_id}:ledger"

