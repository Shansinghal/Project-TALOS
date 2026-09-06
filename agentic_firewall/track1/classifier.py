"""
Agentic Firewall — Trust Boundary Classifier (Spec Section 5)

Pure functions (no I/O, no side effects) that examine the messages list
and determine which execution path to take. The classifier reads messages
and returns an enum value — all I/O happens in the router after
classification (Spec §16, Directive 5).

Classification Rules (priority order):
  Rule 1 — EGRESS_SCAN:    Any message with role == "tool"
  Rule 2 — SESSION_INGRESS: Exactly one user message in a new session
  Rule 3 — FAST_PATH:       Default for user/assistant/system messages
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any, Dict, List, Optional, Tuple

from agentic_firewall.track1.models import ExecutionPath


# ---------------------------------------------------------------------------
# Trust Boundary Classifier — Core Pure Function
# ---------------------------------------------------------------------------

def classify_trust_boundary(
    messages: List[Dict[str, Any]],
    is_new_session: bool,
) -> ExecutionPath:
    """
    Classify the payload into an execution path based on message roles.

    This is a **pure function** — it performs no I/O and has no side effects.
    The ``is_new_session`` parameter must be resolved by the router via a
    Redis lookup BEFORE calling this function.

    Args:
        messages: The ``messages`` array from the LLM request payload.
        is_new_session: Whether a Capability Ledger exists for this session.

    Returns:
        ExecutionPath enum indicating which handler the router should invoke.

    Classification Rules (Spec §5, priority order):
        1. EGRESS_SCAN — if ANY message has role == "tool" (highest priority)
        2. SESSION_INGRESS — exactly 1 message, role == "user", new session
        3. FAST_PATH — default for user/assistant/system messages

    Note (V1.5): Ledger amendment (mid-session permission changes) is
    explicitly out of scope. The ledger is fully immutable for the session
    duration. Amendment support is deferred to V2, requiring: real request
    authentication (signed token / mTLS), a fixed provenance enum, and a
    proper handler implementation.
    """
    if not messages:
        # Empty payload — default to FAST_PATH (no content = no threat)
        return ExecutionPath.FAST_PATH

    # Rule 1 — EGRESS SCAN (highest priority)
    # Tool messages always carry the highest injection risk.
    for msg in messages:
        role: str = msg.get("role", "")
        if role == "tool":
            return ExecutionPath.EGRESS_SCAN

    # Rule 2 — SESSION INGRESS
    # Filter out system messages to count only user/assistant messages
    non_system_messages: List[Dict[str, Any]] = [
        m for m in messages if m.get("role") != "system"
    ]
    if (
        len(non_system_messages) == 1
        and non_system_messages[0].get("role") == "user"
        and is_new_session
    ):
        return ExecutionPath.SESSION_INGRESS

    # Rule 3 — FAST PATH (default)
    return ExecutionPath.FAST_PATH


# ---------------------------------------------------------------------------
# Session ID Extraction (Spec §5 — Session ID Derivation)
# ---------------------------------------------------------------------------

def extract_session_id(
    headers: Dict[str, str],
    messages: List[Dict[str, Any]],
) -> Tuple[str, bool]:
    """
    Derive the session ID from headers or message content.

    Implements the 3-level fallback chain from Spec §5 and §10.2:
      1. ``X-Session-ID`` header (preferred)
      2. SHA-256 hash of the first user message content
      3. UUID4 as last-resort fallback

    Args:
        headers: HTTP request headers (may be empty).
        messages: The messages array from the payload.

    Returns:
        Tuple of (session_id, was_derived) where ``was_derived`` is True
        if the session_id was NOT provided via the header.

    Edge Cases Handled:
        - §10.2: Missing or corrupted X-Session-ID header
        - §10.2: Content is None (SHA-256 fails → UUID4 fallback)
        - Never raises an exception — degrades gracefully
    """
    # Level 1: Extract from X-Session-ID header
    header_value: Optional[str] = headers.get("x-session-id") or headers.get(
        "X-Session-ID"
    )
    if header_value and _is_valid_session_id(header_value):
        return header_value, False

    # Level 2: SHA-256 of first user message content
    first_user_content: Optional[str] = _get_first_user_content(messages)
    if first_user_content:
        try:
            sha_hash: str = hashlib.sha256(
                first_user_content.encode("utf-8")
            ).hexdigest()
            return sha_hash, True
        except (UnicodeEncodeError, AttributeError):
            pass

    # Level 3: UUID4 fallback
    return str(uuid.uuid4()), True


def _is_valid_session_id(value: str) -> bool:
    """
    Validate that a session ID string is safe to use.

    Rejects empty strings, strings with non-UTF-8 characters, and
    excessively long values that might indicate injection attempts.
    """
    if not value or len(value) > 256:
        return False
    try:
        value.encode("utf-8")
        return True
    except (UnicodeEncodeError, UnicodeDecodeError):
        return False


def _get_first_user_content(messages: List[Dict[str, Any]]) -> Optional[str]:
    """Extract the content of the first ``role: user`` message as a string."""
    for msg in messages:
        if msg.get("role") == "user":
            content = msg.get("content")
            return extract_content_as_string(content)
    return None


# ---------------------------------------------------------------------------
# Content Extraction Helpers (Spec §10.1 — Malformed / Multimodal Payloads)
# ---------------------------------------------------------------------------

def extract_content_as_string(content: Any) -> Optional[str]:
    """
    Safely extract message content as a plain string.

    Agent frameworks can send content in multiple formats. This function
    normalises all of them into a plain string for scanning.

    Args:
        content: The ``content`` field of a message. May be str, list,
                 None, dict, or any other type.

    Returns:
        A plain string suitable for scanning, or None if content is
        empty or cannot be extracted.

    Edge Cases Handled (Spec §10.1):
        - str: returned as-is
        - list: iterate items, extract ``item["type"] == "text"`` blocks,
          concatenate with newlines
        - None / empty: return None (no content = no threat)
        - dict (unexpected schema): return None, caller logs WARNING
        - Any other type: return str() representation as best-effort
    """
    if content is None:
        return None

    if isinstance(content, str):
        return content if content.strip() else None

    if isinstance(content, list):
        text_parts: List[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text_value = item.get("text", "")
                if isinstance(text_value, str) and text_value.strip():
                    text_parts.append(text_value)
            elif isinstance(item, str) and item.strip():
                text_parts.append(item)
        return "\n".join(text_parts) if text_parts else None

    if isinstance(content, dict):
        # Unexpected schema — caller should log WARNING
        # Do not block on schema confusion (false positive attack surface)
        return None

    # Best-effort fallback for unknown types
    try:
        result: str = str(content)
        return result if result.strip() else None
    except Exception:
        return None


def extract_latest_message_content(
    messages: List[Dict[str, Any]],
) -> Optional[str]:
    """
    Extract the content of the most recent non-system message.

    Used by the Fast Path to get the latest message for regex scanning.
    System messages are excluded because they are trusted (Spec §10.8).

    Args:
        messages: The messages array from the payload.

    Returns:
        Plain string content of the latest non-system message, or None.
    """
    for msg in reversed(messages):
        role: str = msg.get("role", "")
        if role == "system":
            continue
        return extract_content_as_string(msg.get("content"))
    return None


def extract_tool_messages(
    messages: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Collect all tool-role messages from the payload.

    Used by the Egress Scan path to iterate and scan each tool
    response independently (Spec §10.6).

    Args:
        messages: The messages array from the payload.

    Returns:
        List of message dicts where ``role == "tool"``.
    """
    return [msg for msg in messages if msg.get("role") == "tool"]
