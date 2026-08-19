"""
Agentic Firewall — Track 3 Pydantic Schemas (Spec §3.2)

All data contracts for the State Manager & Capability Ledger.
CapabilityLedger is the superset schema serving both Track 1 and Track 2.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ---------------------------------------------------------------------------
# Capability Ledger — Canonical immutable session state
# ---------------------------------------------------------------------------

class CapabilityLedger(BaseModel):
    """
    Per-session immutable execution constraints.

    Frozen at session ingress. Never overwritten by tool outputs.
    Superset schema: includes fields for both Track 1 (authorized_domains)
    and Track 2 (authorized_actions, session_constraints).
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    session_id: str
    authorized_tools: List[str] = Field(default_factory=list)
    authorized_targets: List[str] = Field(default_factory=list)
    authorized_domains: List[str] = Field(default_factory=list)
    authorized_actions: List[str] = Field(default_factory=list)
    session_constraints: Dict[str, Any] = Field(default_factory=dict)
    task_objective: str = ""
    session_created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    ttl_seconds: int = 3600


# ---------------------------------------------------------------------------
# Regex Verdict — Returned by fast-path scan to Track 1
# ---------------------------------------------------------------------------

class RegexVerdict(BaseModel):
    """
    Fast-path regex scan result for Track 1 routing decisions.

    Maps from HeuristicResult for Track 1 consumption.
    """

    is_malicious: bool
    reason: str = ""
    confidence_score: float = Field(default=0.0, ge=0.0, le=1.0)
    matched_patterns: List[str] = Field(default_factory=list)
    scan_duration_ms: float = Field(default=0.0, ge=0.0)


# ---------------------------------------------------------------------------
# Heuristic Result — Internal Track 3 scan output
# ---------------------------------------------------------------------------

class MLClassifierResult(BaseModel):
    """Result from ONNX DeBERTa prompt-injection classifier."""

    label: Literal["SAFE", "INJECTION"] = "SAFE"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    inference_ms: float = Field(default=0.0, ge=0.0)
    available: bool = True  # False if model not loaded


class HeuristicResult(BaseModel):
    """Full heuristic scan result with escalation flag."""

    is_malicious: bool
    matched_patterns: List[str] = Field(default_factory=list)
    confidence_score: float = Field(default=0.0, ge=0.0, le=1.0)
    scan_duration_ms: float = Field(default=0.0, ge=0.0)
    session_id: str = ""
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    escalate_to_track2: bool = False
    ml_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    ml_label: Optional[str] = None


# ---------------------------------------------------------------------------
# Extraction Models — Ollama-based ledger field extraction
# ---------------------------------------------------------------------------

class LedgerExtractionInput(BaseModel):
    """Input payload for Ollama extraction call."""

    raw_text: str
    session_id: str


class LedgerExtractionOutput(BaseModel):
    """
    Strict JSON schema returned by Ollama extraction.

    model_validator rejects empty authorized_tools — an agent with
    no tools is a misconfiguration or extraction failure.
    """

    authorized_tools: List[str] = Field(default_factory=list)
    authorized_targets: List[str] = Field(default_factory=list)
    authorized_domains: List[str] = Field(default_factory=list)
    authorized_actions: List[str] = Field(default_factory=list)
    session_constraints: Dict[str, Any] = Field(default_factory=dict)
    task_objective: str = ""


# ---------------------------------------------------------------------------
# Session Metadata
# ---------------------------------------------------------------------------

class SessionMetadata(BaseModel):
    """Tracks session lifecycle in Redis."""

    session_id: str
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    last_activity: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    message_count: int = 0
    security_event_count: int = 0


# ---------------------------------------------------------------------------
# Security Event
# ---------------------------------------------------------------------------

class SecurityEvent(BaseModel):
    """Typed security event for audit trail."""

    event_type: Literal[
        "LEDGER_TAMPER_ATTEMPT",
        "ORPHAN_KEY",
        "HEURISTIC_MATCH",
        "ML_CLASSIFIER_MATCH",
        "TTL_EXPIRY",
        "EXTRACTION_FAILURE",
        "EXTRACTION_DRIFT",
        "SESSION_REVOKED",
        "ENCODING_BYPASS_PROBE",
        "UNEXPECTED_CACHE_MISS",
    ]
    session_id: Optional[str] = None
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    details: Dict[str, Any] = Field(default_factory=dict)
