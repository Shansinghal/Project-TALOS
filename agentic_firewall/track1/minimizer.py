"""
Agentic Firewall — Context-Minimization Logic (Spec Section 8)

Performs surgical in-place replacement of raw tool message content with
Track 2's sanitized symbolic summaries. This is Track 1's own responsibility
— it is not delegated to Track 2 or Track 3.

Critical constraint: Raw tool content must NEVER reach the upstream LLM.
Even if Track 2 marks content as safe, the raw text is always replaced.
The upstream LLM only ever sees Track 2's symbolic summary.
"""

from __future__ import annotations

from typing import Any, Dict, List

import structlog

from agentic_firewall.track1.models import MinimizationMetrics, ScanVerdict

logger = structlog.get_logger(__name__)

# Prefix prepended to every sanitized summary for auditability (Spec §8)
_SANITIZED_PREFIX: str = "[SANITIZED] "


def apply_context_minimization(
    messages: List[Dict[str, Any]],
    tool_verdicts: Dict[int, ScanVerdict],
) -> MinimizationMetrics:
    """
    Replace raw tool content with sanitized summaries **in-place**.

    This function mutates ``messages`` directly — it does NOT create a copy.
    The ``data["messages"]`` list in the LiteLLM kwargs is modified in-place
    so that the upstream LLM never sees raw tool data.

    Args:
        messages: The ``messages`` list from ``data["messages"]`` in the
                  LiteLLM request kwargs. Modified **in-place**.
        tool_verdicts: Mapping of message index → ``ScanVerdict`` for each
                       tool message. Only verdicts with ``is_malicious=False``
                       should be present (malicious verdicts are already
                       blocked before this function is called).

    Returns:
        MinimizationMetrics with per-message original/sanitized lengths.
        Returns metrics only — never the messages list (enforces in-place
        semantics per Spec §8).

    Implementation Rules (Spec §8):
        - Preserve ALL fields of the tool message except ``content``
        - Preserve ``tool_call_id`` — required by upstream LLM for function
          call resolution
        - Prepend ``[SANITIZED]`` to the summary string for auditability
        - Log original content length vs. sanitized content length for
          Track 4 metrics
    """
    metrics = MinimizationMetrics()
    total_original: int = 0
    total_sanitized: int = 0

    for msg_index, verdict in tool_verdicts.items():
        if msg_index < 0 or msg_index >= len(messages):
            logger.warning(
                "context_minimization_invalid_index",
                extra={"msg_index": msg_index, "messages_length": len(messages)},
            )
            continue

        message: Dict[str, Any] = messages[msg_index]

        # Verify this is actually a tool message (defensive check)
        if message.get("role") != "tool":
            logger.warning(
                "context_minimization_non_tool_message",
                extra={"msg_index": msg_index, "role": message.get("role")},
            )
            continue

        # Measure original content length
        original_content: Any = message.get("content", "")
        original_length: int = (
            len(original_content)
            if isinstance(original_content, str)
            else len(str(original_content)) if original_content is not None else 0
        )

        # Build sanitized replacement
        summary: str = verdict.sanitized_summary or ""
        sanitized_content: str = f"{_SANITIZED_PREFIX}{summary}"
        sanitized_length: int = len(sanitized_content)

        # --- IN-PLACE REPLACEMENT ---
        # Only the 'content' field is modified. All other fields
        # (tool_call_id, name, etc.) are preserved untouched.
        message["content"] = sanitized_content

        # Record metrics for this replacement
        metrics.replacements[msg_index] = {
            "original_length": original_length,
            "sanitized_length": sanitized_length,
        }
        total_original += original_length
        total_sanitized += sanitized_length

    metrics.total_original_length = total_original
    metrics.total_sanitized_length = total_sanitized

    return metrics
