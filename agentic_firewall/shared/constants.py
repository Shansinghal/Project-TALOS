"""
Agentic Firewall — Shared Constants

Redis key prefixes, threat category strings, and size limits used
across Track 1, Track 2, and Track 3.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Redis Key Prefixes (namespace isolation between tracks)
# ---------------------------------------------------------------------------
TRACK2_CACHE_PREFIX: str = "track2:scan:"
TRACK3_LEDGER_PREFIX: str = "track3:ledger:"

# ---------------------------------------------------------------------------
# Threat Category Strings (Spec §6.2)
# ---------------------------------------------------------------------------
DIRECT_INJECTION: str = "DIRECT_INJECTION"
RECURSIVE_INJECTION: str = "RECURSIVE_INJECTION"
TROJAN_PARAMETER: str = "TROJAN_PARAMETER"
MODEL_POISONING: str = "MODEL_POISONING"
GOAL_DRIFT: str = "GOAL_DRIFT"
UNKNOWN_THREAT: str = "UNKNOWN_THREAT"

# ---------------------------------------------------------------------------
# Size Limits
# ---------------------------------------------------------------------------
MAX_RAW_CONTENT_BYTES: int = 2_097_152  # 2 MB hard limit (§10.3)
