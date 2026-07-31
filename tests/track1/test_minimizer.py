"""
Unit tests for the Context-Minimization logic (Spec §8).

Tests in-place replacement, [SANITIZED] prefix, tool_call_id preservation,
non-tool message integrity, and MinimizationMetrics correctness.
"""

from __future__ import annotations

from agentic_firewall.track1.minimizer import apply_context_minimization
from agentic_firewall.track1.models import ScanVerdict


def _make_verdict(summary: str = "Test summary") -> ScanVerdict:
    """Helper to create a safe ScanVerdict for testing."""
    return ScanVerdict(
        is_malicious=False,
        confidence_score=0.1,
        reason="TEST",
        sanitized_summary=summary,
        chunks_analyzed=1,
        cache_hit=False,
    )


class TestContextMinimization:
    """Core context-minimization tests."""

    def test_tool_content_replaced_in_place(self):
        """The original messages list must be mutated in-place."""
        messages = [
            {"role": "user", "content": "Search for papers"},
            {"role": "tool", "tool_call_id": "call_1", "content": "raw data here"},
        ]
        original_list_id = id(messages)
        verdicts = {1: _make_verdict("Found 3 papers")}

        apply_context_minimization(messages, verdicts)

        assert id(messages) == original_list_id  # Same list object
        assert messages[1]["content"] == "[SANITIZED] Found 3 papers"

    def test_sanitized_prefix_present(self):
        messages = [
            {"role": "tool", "tool_call_id": "call_1", "content": "raw"},
        ]
        verdicts = {0: _make_verdict("Clean summary")}

        apply_context_minimization(messages, verdicts)

        assert messages[0]["content"].startswith("[SANITIZED] ")

    def test_tool_call_id_preserved(self):
        """tool_call_id must be preserved for upstream LLM resolution."""
        messages = [
            {"role": "tool", "tool_call_id": "call_xyz", "content": "raw"},
        ]
        verdicts = {0: _make_verdict("summary")}

        apply_context_minimization(messages, verdicts)

        assert messages[0]["tool_call_id"] == "call_xyz"
        assert messages[0]["role"] == "tool"

    def test_non_tool_messages_untouched(self):
        """User and assistant messages must not be modified."""
        user_msg = {"role": "user", "content": "Hello"}
        asst_msg = {"role": "assistant", "content": "Hi there"}
        tool_msg = {"role": "tool", "tool_call_id": "c1", "content": "raw"}
        messages = [user_msg, asst_msg, tool_msg]
        verdicts = {2: _make_verdict("sanitized")}

        apply_context_minimization(messages, verdicts)

        assert messages[0]["content"] == "Hello"
        assert messages[1]["content"] == "Hi there"
        assert messages[2]["content"] == "[SANITIZED] sanitized"

    def test_multiple_tool_messages(self):
        """Each tool message gets its own sanitized summary."""
        messages = [
            {"role": "tool", "tool_call_id": "c1", "content": "data1"},
            {"role": "user", "content": "question"},
            {"role": "tool", "tool_call_id": "c2", "content": "data2"},
        ]
        verdicts = {
            0: _make_verdict("Summary A"),
            2: _make_verdict("Summary B"),
        }

        apply_context_minimization(messages, verdicts)

        assert messages[0]["content"] == "[SANITIZED] Summary A"
        assert messages[1]["content"] == "question"  # untouched
        assert messages[2]["content"] == "[SANITIZED] Summary B"


class TestMinimizationMetrics:
    """Tests for the MinimizationMetrics return value."""

    def test_returns_metrics_not_messages(self):
        """Function must return MinimizationMetrics, not the messages list."""
        messages = [
            {"role": "tool", "tool_call_id": "c1", "content": "x" * 100},
        ]
        verdicts = {0: _make_verdict("short")}

        result = apply_context_minimization(messages, verdicts)

        assert hasattr(result, "total_original_length")
        assert hasattr(result, "total_sanitized_length")
        assert hasattr(result, "replacements")

    def test_correct_lengths(self):
        original = "a" * 500
        summary = "brief"
        messages = [
            {"role": "tool", "tool_call_id": "c1", "content": original},
        ]
        verdicts = {0: _make_verdict(summary)}

        result = apply_context_minimization(messages, verdicts)

        assert result.total_original_length == 500
        assert result.total_sanitized_length == len("[SANITIZED] brief")
        assert 0 in result.replacements

    def test_invalid_index_skipped(self):
        """Out-of-bounds indices should be skipped gracefully."""
        messages = [
            {"role": "tool", "tool_call_id": "c1", "content": "data"},
        ]
        verdicts = {99: _make_verdict("summary")}

        result = apply_context_minimization(messages, verdicts)

        assert result.total_original_length == 0
        assert messages[0]["content"] == "data"  # unchanged

    def test_non_tool_index_skipped(self):
        """Verdicts pointing to non-tool messages should be skipped."""
        messages = [
            {"role": "user", "content": "hello"},
            {"role": "tool", "tool_call_id": "c1", "content": "data"},
        ]
        verdicts = {0: _make_verdict("summary")}  # index 0 is user, not tool

        result = apply_context_minimization(messages, verdicts)

        assert messages[0]["content"] == "hello"  # unchanged
        assert result.total_original_length == 0

    def test_none_sanitized_summary(self):
        """When sanitized_summary is None, should still work."""
        messages = [
            {"role": "tool", "tool_call_id": "c1", "content": "data"},
        ]
        verdict = ScanVerdict(
            is_malicious=False,
            confidence_score=0.0,
            reason="TEST",
            sanitized_summary=None,
            chunks_analyzed=1,
            cache_hit=False,
        )
        verdicts = {0: verdict}

        apply_context_minimization(messages, verdicts)

        assert messages[0]["content"] == "[SANITIZED] "
