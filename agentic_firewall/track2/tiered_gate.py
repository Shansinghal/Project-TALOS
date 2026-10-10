"""
Agentic Firewall — Track 2 Tiered Context Minimization Gate (§5.7)

Decides whether a preprocessed payload can bypass phi4-mini
summarization. The decision is based on:
  1. DeBERTa classifier confidence (SAFE label, >= threshold)
  2. Payload fits inside the classifier's input window (size gate)
  3. Domain allowlist membership (source domain in trusted set)

ALL three conditions must hold for bypass. Any error defaults to
full-pipeline (fail-closed).

Bypass is LOSSLESS: the complete normalised text is passed through,
never a truncated prefix. The size gate (condition 2) ensures the
classifier has scored the entire payload, not just a prefix.

The ledger cross-reference runs regardless of this gate's
decision — it is NOT bypassed.
"""

from __future__ import annotations

import enum
import logging
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import FrozenSet, List, Optional, Set

import yaml

from agentic_firewall.track3 import ml_classifier
from agentic_firewall.track2.chunker import count_tokens

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Target Extraction Regexes (reused from capability_crossref.py patterns)
# ---------------------------------------------------------------------------
# B8-twin fix: bound the local part ({1,64}, RFC 5321) so the scan is linear;
# domain quantifiers unchanged, so the extracted-target set is unchanged.
_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+")
_URL_RE = re.compile(r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*")
_SHELL_CMD_RE = re.compile(
    r"\b(?:rm\s+-|wget\s+|curl\s+|sudo\s+|chmod\s+|chown\s+|mkfs|dd\s+if=|nc\s+-|ncat\s+)\b"
    r"|eval\s*\(['\"]|exec\s*\(['\"]|base64\s+(-d|-D|--decode)\b"
    r"|\b(?:bash|sh|zsh|powershell|cmd)\s+(-c|-Command|/c)\b",
    re.IGNORECASE,
)


class TierDecision(enum.Enum):
    """Routing decision from the tiered gate."""
    BYPASS = "bypass"           # Skip phi4-mini, pass full normalised text
    FULL_PIPELINE = "full_pipeline"  # Route to existing Qwen/phi4-mini pipeline


@dataclass(frozen=True)
class TierResult:
    """Complete result from the tiered gating decision."""
    decision: TierDecision
    classifier_label: Optional[str] = None
    classifier_confidence: Optional[float] = None
    classifier_available: bool = True
    domain_in_allowlist: bool = False
    payload_within_window: bool = False
    payload_classifier_tokens: int = 0
    reason: str = ""
    gate_latency_ms: float = 0.0


@dataclass(frozen=True)
class RawTextTargets:
    """Extracted targets from raw text for ledger cross-reference."""
    emails: List[str]
    urls: List[str]
    shell_commands: List[str]


def evaluate_tier(
    normalised_text: str,
    source_domain: Optional[str],
    confidence_threshold: float,
    max_bypass_tokens: int,
    domain_allowlist_path: str,
) -> TierResult:
    """
    Evaluate whether a payload qualifies for the bypass tier.

    FAIL-CLOSED: Any exception in this function returns FULL_PIPELINE.
    The caller must handle this as a safe default.

    Bypass requires ALL three conditions:
      1. DeBERTa classifier reports SAFE at or above confidence_threshold
      2. Payload fits inside the classifier's input window (size gate)
      3. Connection-verified source domain is on the allowlist

    Args:
        normalised_text: Preprocessed, normalised content from Stage 0.
        source_domain: Domain the tool output originated from (if known).
        confidence_threshold: Minimum SAFE confidence for bypass.
        max_bypass_tokens: Maximum classifier tokens for bypass eligibility.
        domain_allowlist_path: Path to the domain allowlist YAML.

    Returns:
        TierResult with decision and diagnostic fields.
    """
    start = time.perf_counter()

    try:
        # Step 1: Check classifier availability
        if not ml_classifier.is_loaded():
            return TierResult(
                decision=TierDecision.FULL_PIPELINE,
                classifier_available=False,
                reason="ML classifier not loaded — fail-closed to full pipeline",
                gate_latency_ms=_elapsed_ms(start),
            )

        # Step 2a: Run DeBERTa classifier
        ml_result = ml_classifier.classify(normalised_text)

        if not ml_result.available:
            return TierResult(
                decision=TierDecision.FULL_PIPELINE,
                classifier_label=ml_result.label,
                classifier_confidence=ml_result.confidence,
                classifier_available=False,
                reason="ML classifier unavailable — fail-closed to full pipeline",
                gate_latency_ms=_elapsed_ms(start),
            )

        is_high_confidence_safe = (
            ml_result.label == "SAFE"
            and ml_result.confidence >= confidence_threshold
        )

        if not is_high_confidence_safe:
            return TierResult(
                decision=TierDecision.FULL_PIPELINE,
                classifier_label=ml_result.label,
                classifier_confidence=ml_result.confidence,
                reason=(
                    f"Classifier result {ml_result.label}@{ml_result.confidence:.4f} "
                    f"below threshold {confidence_threshold} — full pipeline"
                ),
                gate_latency_ms=_elapsed_ms(start),
            )

        # Step 2b: Size gate — payload must fit inside classifier window
        classifier_token_count = ml_classifier.count_tokens(normalised_text)
        if classifier_token_count == 0:
            # Tokenizer not loaded — can't verify size → fail-closed
            return TierResult(
                decision=TierDecision.FULL_PIPELINE,
                classifier_label=ml_result.label,
                classifier_confidence=ml_result.confidence,
                payload_classifier_tokens=0,
                reason="Classifier tokenizer unavailable — cannot verify payload size",
                gate_latency_ms=_elapsed_ms(start),
            )

        if classifier_token_count > max_bypass_tokens:
            return TierResult(
                decision=TierDecision.FULL_PIPELINE,
                classifier_label=ml_result.label,
                classifier_confidence=ml_result.confidence,
                payload_within_window=False,
                payload_classifier_tokens=classifier_token_count,
                reason=(
                    f"Payload exceeds classifier window "
                    f"({classifier_token_count} > {max_bypass_tokens}) — full pipeline"
                ),
                gate_latency_ms=_elapsed_ms(start),
            )

        # Step 3: Check domain allowlist
        allowlist = _load_domain_allowlist(domain_allowlist_path)
        domain_ok = source_domain is not None and source_domain.lower() in allowlist

        if not domain_ok:
            return TierResult(
                decision=TierDecision.FULL_PIPELINE,
                classifier_label=ml_result.label,
                classifier_confidence=ml_result.confidence,
                domain_in_allowlist=False,
                payload_within_window=True,
                payload_classifier_tokens=classifier_token_count,
                reason=(
                    f"Domain '{source_domain}' not in allowlist — "
                    f"full pipeline despite high confidence"
                ),
                gate_latency_ms=_elapsed_ms(start),
            )

        # All three conditions met → BYPASS
        return TierResult(
            decision=TierDecision.BYPASS,
            classifier_label=ml_result.label,
            classifier_confidence=ml_result.confidence,
            domain_in_allowlist=True,
            payload_within_window=True,
            payload_classifier_tokens=classifier_token_count,
            reason="High-confidence SAFE + within classifier window + allowlisted domain → bypass",
            gate_latency_ms=_elapsed_ms(start),
        )

    except Exception as exc:
        logger.error(
            "tiered_gate_error",
            extra={"error": str(exc)},
        )
        return TierResult(
            decision=TierDecision.FULL_PIPELINE,
            reason=f"Gate error — fail-closed: {exc}",
            gate_latency_ms=_elapsed_ms(start),
        )


def extract_targets_from_raw_text(text: str) -> RawTextTargets:
    """
    Extract emails, URLs, and shell commands from raw text using
    compiled regexes. This is the bypass-path equivalent of Qwen's
    extracted_targets field — used for the always-on ledger cross-reference.

    This function has NO LLM dependency. It is purely deterministic.
    """
    emails = _EMAIL_RE.findall(text)
    urls = _URL_RE.findall(text)
    shell_commands = [
        m.group(0) for m in _SHELL_CMD_RE.finditer(text)
    ]
    return RawTextTargets(
        emails=list(set(emails)),
        urls=list(set(urls)),
        shell_commands=list(set(shell_commands)),
    )


def build_bypass_passthrough(normalised_text: str) -> str:
    """
    Return the complete normalised text for the bypass path.

    Bypass is LOSSLESS — no truncation, no rewrite.
    The size gate has already confirmed the payload fits inside
    the classifier window, so passing it through whole is safe.
    """
    return normalised_text


@lru_cache(maxsize=1)
def _load_domain_allowlist(path: str) -> FrozenSet[str]:
    """Load and cache the domain allowlist from YAML. Returns empty set on error."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        domains = data.get("domains", []) if data else []
        return frozenset(d.lower() for d in domains)
    except Exception as exc:
        logger.error(
            "domain_allowlist_load_failed",
            extra={"path": path, "error": str(exc)},
        )
        return frozenset()


def _elapsed_ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000
