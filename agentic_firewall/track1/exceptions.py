"""
Agentic Firewall — Track 1 Custom Exceptions

Maps firewall security events to HTTP status codes with structured metadata
for downstream logging by Track 4 (Spec §10.3, §10.4, §10.5).

Each exception carries structured metadata (session_id, threat_category,
reason) so that the router can emit a ``FirewallEvent`` before re-raising
as an ``HTTPException``.
"""

from __future__ import annotations

from typing import Optional


class FirewallBaseException(Exception):
    """
    Base exception for all firewall security events.

    Carries structured metadata used by the router to build a
    ``FirewallEvent`` before converting to an ``HTTPException``.

    Attributes:
        status_code: HTTP status code to return to the caller.
        detail: Human-readable description sent in the HTTP response body.
        session_id: Session that triggered the exception.
        threat_category: Threat classification string, if applicable.
        t1_queue_wait_ms: Wait for Track 1's scan slot, when the exception
            came from a Track 2 scan (telemetry; set by the router).
    """

    t1_queue_wait_ms: Optional[float] = None

    def __init__(
        self,
        status_code: int,
        detail: str,
        session_id: Optional[str] = None,
        threat_category: Optional[str] = None,
    ) -> None:
        self.status_code: int = status_code
        self.detail: str = detail
        self.session_id: Optional[str] = session_id
        self.threat_category: Optional[str] = threat_category
        super().__init__(detail)


class FirewallBlockException(FirewallBaseException):
    """
    Raised when Track 2 or Track 3 returns a malicious verdict.

    Always produces HTTP 403. The connection to the upstream LLM is
    severed immediately — no payload is forwarded.

    Handles: Spec §6.1 Step 4, §6.2 Step 3, §6.3 Step 4.
    """

    def __init__(
        self,
        detail: str,
        session_id: Optional[str] = None,
        threat_category: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=403,
            detail=detail,
            session_id=session_id,
            threat_category=threat_category,
        )


class ScanTimeoutException(FirewallBaseException):
    """
    Raised when Track 2 (Qwen inference) exceeds the scan timeout.

    Defaults to FAIL-SECURE: the request is blocked with HTTP 403.
    No retry is attempted — a timeout on a security scan is itself
    a security event (Spec §10.3).

    Handles: Edge Case 10.3 — Track 2 Timeout (Qwen Hardware Hang).
    """

    def __init__(
        self,
        session_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=403,
            detail="SCAN_TIMEOUT: Fail-secure block",
            session_id=session_id,
            threat_category="SCAN_TIMEOUT",
        )


class SchemaViolationException(FirewallBaseException):
    """
    Raised when Track 2 returns a response that fails Pydantic validation.

    This may indicate quarantined model poisoning — an attacker crafting
    tool data that causes Qwen 3.5 to produce malformed JSON. Defaults
    to FAIL-SECURE with HTTP 403 (Spec §10.4).

    Handles: Edge Case 10.4 — Track 2 Returns Invalid Schema.
    """

    def __init__(
        self,
        detail: str = "SCHEMA_VIOLATION: Fail-secure block",
        session_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=403,
            detail=detail,
            session_id=session_id,
            threat_category="SCHEMA_VIOLATION",
        )


class StateServiceUnavailableException(FirewallBaseException):
    """
    Raised when Redis is unavailable and the current execution path
    cannot proceed without state.

    Produces HTTP 503 on SESSION_INGRESS and EGRESS_SCAN paths where
    the Capability Ledger is required. On FAST_PATH, the router
    degrades gracefully instead of raising this exception (Spec §10.5).

    Handles: Edge Case 10.5 — Track 3 Redis Connection Failure.
    """

    def __init__(
        self,
        detail: str = "State service unavailable",
        session_id: Optional[str] = None,
    ) -> None:
        super().__init__(
            status_code=503,
            detail=detail,
            session_id=session_id,
            threat_category=None,
        )
