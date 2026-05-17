"""
Agentic Firewall — Track 3 Exception Hierarchy

All exceptions inherit from AgenticFirewallError and carry
session_id + structured detail dict for log context.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from agentic_firewall.shared.exceptions import AgenticFirewallError


class LedgerTamperError(AgenticFirewallError):
    """Tamper attempt detected on frozen Capability Ledger."""

    def __init__(self, session_id: str, detail: Optional[Dict[str, Any]] = None):
        super().__init__(
            f"Ledger tamper attempt for session {session_id}",
            session_id=session_id,
            detail=detail,
        )


class ExtractionTimeoutError(AgenticFirewallError):
    """Ollama did not respond within the configured timeout."""

    def __init__(self, session_id: str, timeout_seconds: float = 15.0):
        super().__init__(
            f"Extraction timed out after {timeout_seconds}s for session {session_id}",
            session_id=session_id,
            detail={"timeout_seconds": timeout_seconds},
        )


class ExtractionValidationError(AgenticFirewallError):
    """Ollama returned JSON that fails Pydantic validation."""

    def __init__(self, session_id: str, detail: Optional[Dict[str, Any]] = None):
        super().__init__(
            f"Extraction validation failed for session {session_id}",
            session_id=session_id,
            detail=detail,
        )


class RedisUnavailableError(AgenticFirewallError):
    """Redis is unreachable or returned a persistent error."""

    def __init__(
        self,
        message: str = "Redis unavailable",
        session_id: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, session_id=session_id, detail=detail)


class SessionNotFoundError(AgenticFirewallError):
    """Session ID has no corresponding Redis keys."""

    def __init__(self, session_id: str):
        super().__init__(
            f"Session {session_id} not found",
            session_id=session_id,
        )


class PatternLoadError(AgenticFirewallError):
    """YAML pattern file is missing or malformed."""

    def __init__(self, path: str, detail: Optional[Dict[str, Any]] = None):
        super().__init__(
            f"Failed to load patterns from {path}",
            detail=detail,
        )


class ConfigurationError(AgenticFirewallError):
    """Startup validation failure — bad env vars or unreachable services."""

    def __init__(self, message: str, detail: Optional[Dict[str, Any]] = None):
        super().__init__(message, detail=detail)
