"""
Agentic Firewall — Track 2 Data Models (Spec §6)

Pydantic v2 models for the Semantic Bouncer microservice.
ScanRequest/ScanResult are the external API contract with Track 1.
QwenChunkAnalysis is internal-only and never exposed externally.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)

from agentic_firewall.shared.constants import MAX_RAW_CONTENT_BYTES

# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------
_TOOL_NAME_REGEX = re.compile(r"^[a-zA-Z0-9_\-]{1,64}$")


# ---------------------------------------------------------------------------
# Inbound — ScanRequest (§6.1)
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    """
    Inbound payload from Track 1 to POST /scan.

    Attributes:
        session_id: Redis namespace key for Track 3 Capability Ledger.
        tool_name: Name of the tool whose output is being scanned.
            Validated against allowlist regex (§10.10).
        raw_content: Unmodified raw text from the tool. Max 2 MB.
        content_encoding: Encoding of the raw content for normalisation.
        request_id: UUID4 for cross-track correlation logging.
        timestamp_utc: ISO 8601 UTC timestamp for TTL and audit.
    """

    session_id: str
    tool_name: str
    raw_content: str
    content_encoding: Literal["utf-8", "latin-1", "detected"] = "utf-8"
    request_id: str
    timestamp_utc: datetime

    # Domain the tool output originated from. MUST be derived from the
    # verified TLS/connection-level hostname of the actual HTTP fetch that
    # produced this content (e.g., response.url after redirects), never
    # from a string parsed out of conversation history or agent-generated
    # text. If Track 1 cannot establish this domain from a verified
    # network-level source, it MUST pass None — never a best-guess parse.
    source_domain: Optional[str] = None

    @field_validator("tool_name")
    @classmethod
    def validate_tool_name(cls, v: str) -> str:
        """Reject tool_name values containing injection content (§10.10)."""
        if not _TOOL_NAME_REGEX.match(v):
            raise ValueError(
                f"tool_name must match {_TOOL_NAME_REGEX.pattern}, got: {v!r}"
            )
        return v

    @field_validator("raw_content")
    @classmethod
    def validate_content_size(cls, v: str) -> str:
        """Enforce 2 MB hard limit on raw content (§10.3)."""
        byte_len = len(v.encode("utf-8", errors="replace"))
        if byte_len > MAX_RAW_CONTENT_BYTES:
            raise ValueError(
                f"raw_content exceeds {MAX_RAW_CONTENT_BYTES} bytes "
                f"(got {byte_len})"
            )
        return v


# ---------------------------------------------------------------------------
# Outbound — ScanResult (§6.2)
# ---------------------------------------------------------------------------

class ScanResult(BaseModel):
    """
    Outbound payload returned by Track 2 to Track 1.

    NOTE: This model has NO ``reasoning`` field. Qwen's chain-of-thought
    stays inside QwenChunkAnalysis and is written only to structlog.
    This prevents detection signature leakage (§15 Constraint 3).

    Attributes:
        request_id: Echo of inbound request_id for correlation.
        verdict: Binary classification — SAFE or MALICIOUS.
        confidence: Value in [0.0, 1.0].
        sanitised_summary: Clean symbolic summary (only if SAFE).
        llm_tag: HMAC-SHA256 tag proving Track 2 authorship (only if SAFE).
        threat_category: Threat type (only if MALICIOUS).
        threat_detail: Sanitised explanation (no executable content).
        cache_hit: Whether result was served from Redis cache.
        chunks_analysed: Number of chunks sent to Qwen (0 on cache hit).
        scan_latency_ms: Wall-clock latency of the full pipeline.
        queue_wait_ms: Total wait for chunk semaphore slots (telemetry).
        chunk_inference_ms: Total LLM time across chunks (telemetry).
        final_pass_inference_ms: LLM time of the final pass (telemetry).
    """

    request_id: str
    verdict: Literal["SAFE", "MALICIOUS"]
    confidence: float = Field(ge=0.0, le=1.0)
    sanitised_summary: Optional[str] = None
    llm_tag: Optional[str] = None
    threat_category: Optional[str] = None
    threat_detail: Optional[str] = None
    cache_hit: bool = False
    chunks_analysed: int = Field(default=0, ge=0)
    scan_latency_ms: float = Field(default=0.0, ge=0.0)
    queue_wait_ms: float = Field(default=0.0, ge=0.0)
    chunk_inference_ms: float = Field(default=0.0, ge=0.0)
    final_pass_inference_ms: float = Field(default=0.0, ge=0.0)


# ---------------------------------------------------------------------------
# Internal — QwenChunkAnalysis (§6.3)
# ---------------------------------------------------------------------------

class QwenChunkAnalysis(BaseModel):
    """
    Strict Pydantic model for validating every Qwen 3.5 JSON response.

    This model is INTERNAL ONLY — never exposed in any API response.
    The ``reasoning`` field is logged to structlog for Track 4 audit
    but never surfaces in ScanResult (§15 Constraint 3).

    If validation fails, the chunk defaults to verdict=MALICIOUS
    with threat_category=MODEL_POISONING (§10.1).
    """
    model_config = ConfigDict(extra='forbid')

    verdict: Literal["SAFE", "MALICIOUS", "UNCERTAIN"]
    confidence: float = Field(ge=0.0, le=1.0)
    threat_category: Optional[str] = None
    reasoning: str  # Internal only — never in ScanResult
    extracted_targets: List[str] = Field(default_factory=list)
    sanitised_fragment: str = ""


# ---------------------------------------------------------------------------
# Capability Ledger (local read-only copy from Track 3)
# ---------------------------------------------------------------------------

class CapabilityLedger(BaseModel):
    """
    Immutable local copy of the Track 3 Capability Ledger.

    Track 2 retrieves this via HTTP from Track 3 and stores it
    in a frozen Pydantic model. Track 2 must never modify it (§15.4).
    """

    model_config = ConfigDict(frozen=True)

    authorized_tools: List[str] = Field(default_factory=list)
    authorized_targets: List[str] = Field(default_factory=list)
    authorized_actions: List[str] = Field(default_factory=list)
    session_constraints: Dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Health Response (§7)
# ---------------------------------------------------------------------------

class HealthResponse(BaseModel):
    """Health probe response consumed by Track 4 and orchestration."""

    model_config = ConfigDict(protected_namespaces=())

    status: str  # "healthy" | "degraded"
    ollama_reachable: bool
    redis_reachable: bool
    model_loaded: bool
    version: str = "1.0.0"
