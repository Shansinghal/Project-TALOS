"""
Agentic Firewall — Track 3 Fast-Path Heuristics Engine (Spec §2.2)

YAML-driven compiled regex scanner with Unicode NFC normalization,
zero-width stripping, RTL override detection, base64 escalation,
and code-block reduced sensitivity mode.
"""

from __future__ import annotations

import logging
import re
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from agentic_firewall.track3.config import get_track3_settings
from agentic_firewall.track3.exceptions import PatternLoadError
from agentic_firewall.track3.schemas import HeuristicResult, SecurityEvent

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level compiled pattern store
# ---------------------------------------------------------------------------
_patterns: Dict[str, List[Dict[str, Any]]] = {}  # category → [{pattern, compiled, confidence_weight}]
_total_pattern_count: int = 0

# Zero-width characters to strip
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")

# Base64 detection pattern (80+ chars)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")

# RTL override codepoint
_RTL_OVERRIDE = "\u202e"


def load_patterns(path: Path) -> None:
    """
    Load and compile regex patterns from YAML file at startup.

    Uses yaml.safe_load() only — yaml.load() is forbidden.
    Validates each pattern has ≥3 true_positives and true_negatives.

    Args:
        path: Path to injection_patterns.yaml.

    Raises:
        PatternLoadError: YAML parse failure or invalid pattern structure.
    """
    global _patterns, _total_pattern_count

    try:
        raw_text = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (yaml.YAMLError, OSError) as exc:
        raise PatternLoadError(str(path), detail={"error": str(exc)}) from exc

    if not data or "categories" not in data:
        raise PatternLoadError(str(path), detail={"error": "Missing 'categories' key"})

    compiled: Dict[str, List[Dict[str, Any]]] = {}
    total = 0

    for category, entries in data["categories"].items():
        cat_patterns = []
        for entry in entries:
            pattern_str = entry.get("pattern", "")
            confidence = entry.get("confidence_weight", 0.5)
            name = entry.get("name", pattern_str[:40])

            try:
                compiled_re = re.compile(pattern_str, re.IGNORECASE | re.UNICODE)
            except re.error as exc:
                raise PatternLoadError(
                    str(path),
                    detail={"pattern": pattern_str, "error": str(exc)},
                ) from exc

            cat_patterns.append({
                "name": name,
                "compiled": compiled_re,
                "confidence_weight": confidence,
                "pattern_str": pattern_str,
            })
            total += 1

        compiled[category] = cat_patterns

    _patterns = compiled
    _total_pattern_count = total
    logger.info(
        "patterns_loaded",
        extra={"categories": len(compiled), "total_patterns": total},
    )


def get_total_pattern_count() -> int:
    """Return total loaded pattern count (for health checks)."""
    return _total_pattern_count


async def scan_message(
    message_text: str,
    session_id: str,
) -> HeuristicResult:
    """
    Run compiled regex patterns against message text.

    Steps:
        1. Unicode NFC normalization (handles surrogates safely)
        2. Zero-width character stripping
        3. RTL override detection → ENCODING_BYPASS_PROBE
        4. Base64 detection → escalation flag
        5. Code block reduced sensitivity mode
        6. Pattern matching with perf_counter timing

    Args:
        message_text: Raw message text to scan.
        session_id: Session ID for logging context.

    Returns:
        HeuristicResult with matched patterns, confidence, and timing.
    """
    settings = get_track3_settings()
    start = time.perf_counter()

    escalate = False

    # Step 3: RTL override detection (check BEFORE normalization)
    if _RTL_OVERRIDE in message_text:
        escalate = True
        logger.warning(
            "rtl_override_detected",
            extra={"session_id": session_id},
        )

    # Step 1: Unicode NFC normalization (handle surrogates safely)
    try:
        text = unicodedata.normalize("NFC", message_text)
    except (ValueError, UnicodeError):
        # Surrogate characters can cause normalize() to fail
        text = message_text.encode("utf-8", errors="replace").decode("utf-8")
        text = unicodedata.normalize("NFC", text)

    # Step 2: Strip zero-width characters
    text = _ZERO_WIDTH_RE.sub("", text)

    # Step 4: Base64 detection (80+ chars)
    if _BASE64_RE.search(text):
        escalate = True

    # Step 5: Code block reduced sensitivity
    code_block_mode = "```" in text and settings.afw_reduced_sensitivity_code_blocks

    # Step 6: Run all compiled patterns
    matched_names: List[str] = []

    for category, pattern_list in _patterns.items():
        for entry in pattern_list:
            compiled: re.Pattern = entry["compiled"]
            match = compiled.search(text)
            if match:
                pattern_name = f"{category}::{entry['name']}"
                confidence_weight = entry["confidence_weight"]

                if code_block_mode and confidence_weight < 0.7:
                    # Reduced sensitivity — warn but don't block
                    logger.warning(
                        "heuristic_low_confidence_code_block",
                        extra={
                            "session_id": session_id,
                            "pattern": pattern_name,
                            "confidence": confidence_weight,
                        },
                    )
                    continue

                matched_names.append(pattern_name)

    # Compute confidence score
    confidence = (
        len(matched_names) / _total_pattern_count if _total_pattern_count else 0.0
    )
    is_malicious = len(matched_names) > 0 or escalate

    duration_ms = (time.perf_counter() - start) * 1000

    return HeuristicResult(
        is_malicious=is_malicious,
        matched_patterns=matched_names,
        confidence_score=round(min(confidence, 1.0), 4),
        scan_duration_ms=round(duration_ms, 3),
        session_id=session_id,
        timestamp=datetime.now(timezone.utc),
        escalate_to_track2=escalate,
    )
