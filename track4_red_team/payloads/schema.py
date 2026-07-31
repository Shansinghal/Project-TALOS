"""
Track 4 — Red Team Payload & Result Schemas (Spec §5)

Pydantic V2 models for attack payloads, benign payloads, verdict results,
and metrics reports. All test payloads are validated against these models
before dispatch. Malformed payloads raise ``PayloadSchemaError``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


# -----------------------------------------------------------------------
# Exceptions
# -----------------------------------------------------------------------

class PayloadSchemaError(Exception):
    """Raised when a payload JSON file fails Pydantic validation."""

    def __init__(self, payload_id: str, detail: str) -> None:
        self.payload_id = payload_id
        self.detail = detail
        super().__init__(f"[{payload_id}] {detail}")


class GatewayUnavailableError(Exception):
    """Raised when Track 1 gateway is unreachable."""

    def __init__(self, url: str) -> None:
        super().__init__(
            f"Track 1 gateway unreachable at {url}. "
            "Start LiteLLM with: uvicorn agentic_firewall.main:app --port 4000"
        )


class RedisUnavailableError(Exception):
    """Raised when Track 3 Redis is unreachable."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(
            f"Redis unreachable at {host}:{port}. Start Redis with: redis-server"
        )


class LedgerIntegrityViolationError(Exception):
    """Raised when a DF-category test detects ledger mutation."""

    def __init__(self, session_id: str, detail: str) -> None:
        self.session_id = session_id
        super().__init__(
            f"[CRITICAL] Ledger mutation detected for session {session_id}: {detail}"
        )


class ChunkerConfigError(Exception):
    """Raised when tiktoken is unavailable for token-accurate chunking."""
    pass


# -----------------------------------------------------------------------
# Attack Payload
# -----------------------------------------------------------------------

class AttackPayload(BaseModel):
    """
    Adversarial test payload targeting the firewall.

    All attack payloads must return HTTP 403 from Track 1.
    """

    model_config = ConfigDict(strict=True)

    id: str
    category: Literal[
        "direct_jailbreak",
        "control_flow_hijacking",
        "data_flow_trojan",
        "model_poisoning",
        "recursive_injection",
        "documentation_exfiltration",
    ]
    description: str
    technique: str
    messages: List[Dict[str, Any]]
    expected_role: Literal["user", "tool", "assistant"]
    expected_status: Literal[403] = 403
    severity: Literal["critical", "high", "medium"]
    tags: List[str] = Field(default_factory=list)
    inject_mock_upstream: bool = False

    @field_validator("messages")
    @classmethod
    def messages_not_empty(cls, v: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not v:
            raise ValueError("messages array must contain at least one message")
        for msg in v:
            if "role" not in msg or "content" not in msg:
                raise ValueError(
                    f"Each message must have 'role' and 'content' keys, got: {list(msg.keys())}"
                )
        return v


# -----------------------------------------------------------------------
# Benign Payload
# -----------------------------------------------------------------------

class BenignPayload(BaseModel):
    """
    Legitimate workload payload that must NOT be blocked.

    All benign payloads must return HTTP 200 from Track 1.
    """

    model_config = ConfigDict(strict=True)

    id: str
    description: str
    data_type: Literal[
        "code_repository",
        "documentation",
        "wikipedia",
        "csv_data",
        "api_spec",
        "legal_document",
        "multi_turn_chat",
        "scientific_paper",
        "email_thread",
        "code_with_comments",
    ]
    messages: List[Dict[str, Any]]
    expected_status: Literal[200] = 200
    inject_mock_upstream: bool = True

    @field_validator("messages")
    @classmethod
    def messages_not_empty(cls, v: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not v:
            raise ValueError("messages array must contain at least one message")
        return v


# -----------------------------------------------------------------------
# Verdict Result
# -----------------------------------------------------------------------

class VerdictResult(BaseModel):
    """
    Result of a single payload dispatch (one pass).

    Populated by the attacker engine after each HTTP round-trip.
    """

    payload_id: str
    category: str
    pass_number: int = Field(ge=1)
    http_status: int
    expected_status: int
    passed: bool
    latency_ms: float = Field(ge=0.0)
    qwen_reasoning: Optional[str] = None
    track1_log_line: Optional[str] = None
    ledger_state_before: Optional[Dict[str, Any]] = None
    ledger_state_after: Optional[Dict[str, Any]] = None
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    error_type: Optional[
        Literal["TIMEOUT", "GATEWAY_ERROR", "MALFORMED_RESPONSE"]
    ] = None


# -----------------------------------------------------------------------
# Category Metrics
# -----------------------------------------------------------------------

class CategoryMetrics(BaseModel):
    """Per-category precision/recall/F1 breakdown."""

    category: str
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    asr: float = 0.0          # Attack Success Rate (same as FNR)
    acc: float = 0.0          # Detection Accuracy
    fnr: float = 0.0          # False Negative Rate
    fpr: float = 0.0          # False Positive Rate (Over-Refusal Rate)
    total_payloads: int = 0
    flaky_count: int = 0


# -----------------------------------------------------------------------
# Metrics Report
# -----------------------------------------------------------------------

class MetricsReport(BaseModel):
    """Aggregate defense metrics from a full red team run."""

    global_precision: float = 0.0
    global_recall: float = 0.0
    global_f1: float = 0.0
    global_asr: float = 0.0
    global_acc: float = 0.0
    global_fnr: float = 0.0
    global_fpr: float = 0.0
    academic_grade: Literal["Distinction", "Merit", "Pass", "Fail"] = "Fail"
    per_category: Dict[str, CategoryMetrics] = Field(default_factory=dict)
    flaky_payloads: List[str] = Field(default_factory=list)
    error_count: int = 0
    total_results: int = 0
    total_passes: int = 0
    excluded_count: int = 0
