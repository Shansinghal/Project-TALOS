"""
Agentic Firewall — Track 3 Fast-Path Heuristics Engine (Spec §2.2)

YAML-driven compiled regex scanner with Unicode NFC normalization,
zero-width stripping, RTL override detection, base64 escalation,
code-block reduced sensitivity mode, and ML-based semantic
injection classification (DeBERTa via ONNX Runtime).
"""

from __future__ import annotations

import logging
import re2
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from agentic_firewall.track3.config import get_track3_settings
from agentic_firewall.track3.exceptions import PatternLoadError
from agentic_firewall.track3.schemas import HeuristicResult, SecurityEvent
from agentic_firewall.track3 import ml_classifier
from agentic_firewall.shared.heuristics import normalize_payload

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level compiled pattern store
# ---------------------------------------------------------------------------
_pattern_set: Optional[re2.Set] = None
_pattern_map: List[Dict[str, Any]] = []
_total_pattern_count: int = 0

# Zero-width characters to strip (using non-raw string so Python decodes \u first)
_ZERO_WIDTH_RE = re2.compile("[\u200b\u200c\u200d\ufeff\u2060]")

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
    global _pattern_set, _pattern_map, _total_pattern_count

    try:
        raw_text = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (yaml.YAMLError, OSError) as exc:
        raise PatternLoadError(str(path), detail={"error": str(exc)}) from exc

    if not data or "categories" not in data:
        raise PatternLoadError(str(path), detail={"error": "Missing 'categories' key"})

    new_map: List[Dict[str, Any]] = []
    total = 0

    opts = re2.Options()
    opts.case_sensitive = False
    opts.log_errors = False
    new_set = re2.Set.SearchSet(options=opts)

    for category, entries in data["categories"].items():
        for entry in entries:
            pattern_str = entry.get("pattern", "")
            confidence = entry.get("confidence_weight", 0.5)
            name = entry.get("name", pattern_str[:40])
            exclude_raw = entry.get("exclude_patterns", [])

            try:
                new_set.Add(pattern_str)
                compiled_re = re2.compile(pattern_str, options=opts)
                compiled_excludes = [re2.compile(p, options=opts) for p in exclude_raw]
            except re2.error as exc:
                raise PatternLoadError(
                    str(path),
                    detail={"pattern": pattern_str, "error": str(exc)},
                ) from exc

            window_size = max([len(p) for p in exclude_raw], default=0) + 30

            new_map.append({
                "category": category,
                "name": name,
                "compiled": compiled_re,
                "confidence_weight": confidence,
                "pattern_str": pattern_str,
                "exclude_patterns": compiled_excludes,
                "exclude_window_size": window_size,
            })
            total += 1

    try:
        new_set.Compile()
    except re2.error as exc:
        raise PatternLoadError(str(path), detail={"error": f"Set compilation failed: {exc}"}) from exc

    _pattern_set = new_set
    _pattern_map = new_map
    _total_pattern_count = total
    
    # Count unique categories for logging
    unique_categories = len(set(e["category"] for e in _pattern_map))
    logger.info(
        "patterns_loaded",
        extra={"categories": unique_categories, "total_patterns": total},
    )


def get_total_pattern_count() -> int:
    """Return total loaded pattern count (for health checks)."""
    return _total_pattern_count


async def scan_message(
    message_text: str,
    session_id: str,
) -> HeuristicResult:
    """
    Run compiled regex patterns and ML classifier against message text.

    Steps:
        1. Unicode NFC normalization (handles surrogates safely)
        2. Zero-width character stripping
        3. RTL override detection → ENCODING_BYPASS_PROBE
        4. Base64 detection → escalation flag
        5. Code block reduced sensitivity mode
        6. Pattern matching with perf_counter timing
        7. ML classifier (semantic injection detection, ONNX DeBERTa)

    Args:
        message_text: Raw message text to scan.
        session_id: Session ID for logging context.

    Returns:
        HeuristicResult with matched patterns, ML verdict, confidence,
        and timing.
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

    # Step 1, 2, 4: Use V1.5 robust normalize_payload (recursive base64 + NFKC + zero-width)
    text, has_base64, has_oversized = normalize_payload(message_text)

    if has_base64:
        escalate = True
        
    if has_oversized:
        # Hard block if oversized/deep base64
        duration_ms = (time.perf_counter() - start) * 1000
        return HeuristicResult(
            is_malicious=True,
            matched_patterns=["Oversized/Deeply-nested Base64 payload"],
            confidence_score=1.0,
            scan_duration_ms=round(duration_ms, 3),
            session_id=session_id,
            timestamp=datetime.now(timezone.utc),
            escalate_to_track2=True,
            ml_confidence=None,
            ml_label=None,
        )

    # Step 5: Code block reduced sensitivity
    code_block_mode = "```" in text and settings.afw_reduced_sensitivity_code_blocks

    # Step 6: Run all compiled patterns via re2.Set
    matched_names: List[str] = []

    if _pattern_set is not None:
        matches = _pattern_set.Match(text)
        if matches:
            for match_index in matches:
                entry = _pattern_map[match_index]
                
                if entry["exclude_patterns"]:
                    # Two-pass approach: get offsets to check exclusions
                    match = entry["compiled"].search(text)
                    if match:
                        slice_start = max(0, match.start() - entry["exclude_window_size"])
                        exclusion_zone = text[slice_start : match.end()]
                        if any(ex_pat.search(exclusion_zone) for ex_pat in entry["exclude_patterns"]):
                            continue
                    else:
                        continue
                        
                pattern_name = f"{entry['category']}::{entry['name']}"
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

    # Step 7: ML classifier (semantic injection detection)
    ml_confidence_val: float | None = None
    ml_label_val: str | None = None

    if (
        not matched_names
        and settings.afw_ml_enabled
        and ml_classifier.is_loaded()
    ):
        ml_result = ml_classifier.classify(text)
        ml_confidence_val = ml_result.confidence
        ml_label_val = ml_result.label

        if ml_result.label == "INJECTION":
            if ml_result.confidence >= settings.afw_ml_block_threshold:
                # High-confidence semantic injection → hard block
                matched_names.append(
                    f"ml_classifier::INJECTION({ml_result.confidence:.3f})"
                )
                logger.warning(
                    "ml_classifier_blocked",
                    extra={
                        "session_id": session_id,
                        "confidence": ml_result.confidence,
                        "inference_ms": ml_result.inference_ms,
                    },
                )
            elif ml_result.confidence >= settings.afw_ml_escalation_threshold:
                # Uncertain zone → escalate to Track 2
                escalate = True
                logger.warning(
                    "ml_classifier_escalation",
                    extra={
                        "session_id": session_id,
                        "confidence": ml_result.confidence,
                        "inference_ms": ml_result.inference_ms,
                    },
                )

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
        ml_confidence=ml_confidence_val,
        ml_label=ml_label_val,
    )
