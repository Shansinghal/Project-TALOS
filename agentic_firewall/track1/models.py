"""
Agentic Firewall — Track 1 Data Contracts (Spec Section 9)

Pydantic v2 models defining the inter-track data interfaces.
Track 1 owns these contracts. Track 2 and Track 3 must return objects
that conform to these schemas.

All models use strict type validation and exhaustive type hints per
Spec Section 16, Directive 7.
"""

from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import List, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class ExecutionPath(str, enum.Enum):
    """Execution path determined by the Trust Boundary Classifier (Spec §5).

    V1.5 note: LEDGER_AMENDMENT was removed — ledger is fully immutable
    for the session duration.  Amendment support is deferred to V2.
    """

    SESSION_INGRESS = "SESSION_INGRESS"
    FAST_PATH = "FAST_PATH"
    EGRESS_SCAN = "EGRESS_SCAN"


class VerdictType(str, enum.Enum):
    """Verdict categories for firewall event logging (Spec §9.4)."""

    BLOCKED = "BLOCKED"
    SANITIZED = "SANITIZED"
    ALLOWED = "ALLOWED"
    ERROR = "ERROR"


# ---------------------------------------------------------------------------
# Inter-Track Data Contracts
# ---------------------------------------------------------------------------

class CapabilityLedger(BaseModel):
    """
    Immutable capability ledger for a session (Spec §9.1).

    Built once by Track 3 at Session Ingress and stored in Redis with
    TTL=3600s. The ``frozen=True`` config enforces immutability at the
    Python layer — any attempt to mutate fields after creation raises
    a ``ValidationError``.

    Attributes:
        session_id: Unique session identifier.
        authorized_tools: List of tool names the session may invoke.
        authorized_targets: List of allowed target identifiers (e.g. emails).
        authorized_domains: List of allowed domain names.
        max_email_recipients: Maximum number of email recipients per action.
        created_at: UTC timestamp of ledger creation.
        is_immutable: Always True after Track 3 writes it.
    """

    model_config = ConfigDict(frozen=True)

    session_id: str
    authorized_tools: List[str] = Field(default_factory=list)
    authorized_targets: List[str] = Field(default_factory=list)
    authorized_domains: List[str] = Field(default_factory=list)
    max_email_recipients: int = Field(default=1, ge=0)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    is_immutable: bool = True


class ScanVerdict(BaseModel):
    """
    Semantic scan result returned by Track 2 (Spec §9.2).

    Track 2 (Quarantined Engine) produces this after analysing content
    against the Capability Ledger using the local Qwen 3.5 model.

    Attributes:
        is_malicious: Whether the scanned content is malicious.
        confidence_score: Confidence level from 0.0 (benign) to 1.0 (certain threat).
        threat_category: Category of threat detected, if any.
        reason: Human-readable explanation of the verdict.
        sanitized_summary: Clean summary if content is safe; None if malicious.
        chunks_analyzed: Number of content chunks sent to Qwen for analysis.
        cache_hit: Whether the Redis cache was used to short-circuit analysis.
        track2_request_id: request_id Track 1 sent to Track 2 (join key).
        track2_scan_latency_ms: Track 2's own pipeline latency, if reported.
        track2_queue_wait_ms: Track 2 chunk-semaphore wait, if reported.
        track2_chunk_inference_ms: Track 2 chunk LLM time, if reported.
        track2_final_pass_inference_ms: Track 2 final-pass LLM time, if reported.
        t1_queue_wait_ms: Wait for Track 1's scan semaphore slot.

    The telemetry fields never affect the verdict.
    """

    is_malicious: bool
    confidence_score: float = Field(ge=0.0, le=1.0)
    threat_category: Optional[str] = None
    reason: str
    sanitized_summary: Optional[str] = None
    chunks_analyzed: int = Field(default=1, ge=0)
    cache_hit: bool = False
    track2_request_id: Optional[str] = None
    track2_scan_latency_ms: Optional[float] = None
    track2_queue_wait_ms: Optional[float] = None
    track2_chunk_inference_ms: Optional[float] = None
    track2_final_pass_inference_ms: Optional[float] = None
    t1_queue_wait_ms: Optional[float] = None


class RegexVerdict(BaseModel):
    """
    Fast-path regex scan result returned by Track 3 (Spec §9.3).

    Track 3 runs compiled regex patterns against the message content.
    This must complete in under 1ms for SLA compliance.

    Attributes:
        is_malicious: Whether a jailbreak pattern was matched.
        matched_pattern: The regex pattern string that triggered, if any.
        scan_duration_ms: Wall-clock time in milliseconds for the scan.
    """

    is_malicious: bool
    matched_pattern: Optional[str] = None
    scan_duration_ms: float = Field(default=0.0, ge=0.0)


class FirewallEvent(BaseModel):
    """
    Internal log event emitted by Track 1 for Track 4 ingestion (Spec §9.4).

    Written to both structlog and the Redis stream ``stream:firewall_events``
    on every intercepted request, regardless of verdict.

    Attributes:
        event_id: Unique UUID4 identifier for this event.
        session_id: Session identifier (may be ``UNKNOWN`` if derivation failed).
        timestamp: UTC timestamp of the event.
        execution_path: Which path was taken (SESSION_INGRESS, FAST_PATH, EGRESS_SCAN).
        verdict: Outcome category (BLOCKED, SANITIZED, ALLOWED, ERROR).
        http_status: HTTP status code (200, 403, or 503).
        threat_category: Threat type if blocked, else None.
        reason: Human-readable reason for the verdict.
        original_content_length: Original tool content length before sanitization.
        sanitized_content_length: Sanitized content length after replacement.
        track2_cache_hit: Whether Track 2 used a cache hit for this request.
        scan_duration_ms: Total scan wall-clock time in milliseconds.
        track2_request_ids, track2_scan_latency_ms, track2_chunks_analysed,
        track2_queue_wait_ms, track2_inference_ms, t1_queue_wait_ms:
            One entry per Track 2 scan behind this event, in tool-message
            order (one entry on ingress). Join keys and timings for latency
            analysis; None entries mean "not reported".
    """

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    session_id: str = "UNKNOWN"
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    execution_path: str  # ExecutionPath enum value
    verdict: str  # VerdictType enum value
    http_status: int
    threat_category: Optional[str] = None
    reason: Optional[str] = None
    original_content_length: Optional[int] = None
    sanitized_content_length: Optional[int] = None
    track2_cache_hit: Optional[bool] = None
    scan_duration_ms: float = 0.0
    track2_request_ids: List[Optional[str]] = Field(default_factory=list)
    track2_scan_latency_ms: List[Optional[float]] = Field(default_factory=list)
    track2_chunks_analysed: List[Optional[int]] = Field(default_factory=list)
    track2_queue_wait_ms: List[Optional[float]] = Field(default_factory=list)
    track2_inference_ms: List[Optional[float]] = Field(default_factory=list)
    t1_queue_wait_ms: List[Optional[float]] = Field(default_factory=list)


class MinimizationMetrics(BaseModel):
    """
    Metrics returned by the context-minimizer after in-place replacement.

    Each entry in ``replacements`` maps the tool message index in the
    messages list to the original and sanitized content lengths.

    Attributes:
        replacements: Per-tool-message metrics keyed by message index.
        total_original_length: Sum of all original tool content lengths.
        total_sanitized_length: Sum of all sanitized summary lengths.
    """

    replacements: dict[int, dict[str, int]] = Field(default_factory=dict)
    total_original_length: int = 0
    total_sanitized_length: int = 0
