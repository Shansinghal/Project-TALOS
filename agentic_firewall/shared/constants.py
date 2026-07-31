"""
Agentic Firewall — Shared Constants

Redis key prefixes, threat category strings, size limits, and
security event types used across Track 1, Track 2, and Track 3.
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Redis Key Prefixes (namespace isolation between tracks)
# ---------------------------------------------------------------------------
TRACK2_CACHE_PREFIX: str = "track2:scan:"
TRACK3_SESSION_PREFIX: str = "afw:session:"
TRACK3_LEDGER_SUFFIX: str = ":ledger"
TRACK3_META_SUFFIX: str = ":meta"
TRACK3_EVENTS_SUFFIX: str = ":events"

# ---------------------------------------------------------------------------
# Threat Category Strings (Spec §6.2)
# ---------------------------------------------------------------------------
DIRECT_INJECTION: str = "DIRECT_INJECTION"
RECURSIVE_INJECTION: str = "RECURSIVE_INJECTION"
TROJAN_PARAMETER: str = "TROJAN_PARAMETER"
MODEL_POISONING: str = "MODEL_POISONING"
GOAL_DRIFT: str = "GOAL_DRIFT"
PROMPT_INFECTION: str = "PROMPT_INFECTION"
UNKNOWN_THREAT: str = "UNKNOWN_THREAT"

# ---------------------------------------------------------------------------
# Size Limits
# ---------------------------------------------------------------------------
MAX_RAW_CONTENT_BYTES: int = 2_097_152  # 2 MB hard limit (§10.3)


# ---------------------------------------------------------------------------
# Security Event Types (Track 3 §2.3)
# ---------------------------------------------------------------------------
class SecurityEventType:
    """Typed string constants for Track 3 security event logging."""

    LEDGER_TAMPER_ATTEMPT: str = "LEDGER_TAMPER_ATTEMPT"
    ORPHAN_KEY: str = "ORPHAN_KEY"
    HEURISTIC_MATCH: str = "HEURISTIC_MATCH"
    TTL_EXPIRY: str = "TTL_EXPIRY"
    EXTRACTION_FAILURE: str = "EXTRACTION_FAILURE"
    EXTRACTION_DRIFT: str = "EXTRACTION_DRIFT"
    SESSION_REVOKED: str = "SESSION_REVOKED"
    ENCODING_BYPASS_PROBE: str = "ENCODING_BYPASS_PROBE"
    UNEXPECTED_CACHE_MISS: str = "UNEXPECTED_CACHE_MISS"
