"""
Agentic Firewall — Track 2 Capability Cross-Reference (Spec §8 Stage 6)

Validates extracted targets from Qwen chunk analyses against the
Capability Ledger. Detects Trojan Parameter attacks and recursive
injection via shell commands.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

from agentic_firewall.shared.constants import RECURSIVE_INJECTION, TROJAN_PARAMETER
from agentic_firewall.track2.models import CapabilityLedger, QwenChunkAnalysis

# ---------------------------------------------------------------------------
# Pattern Matchers
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_URL_RE = re.compile(r"^https?://([^/\s]+)")
_SHELL_COMMAND_RE = re.compile(
    r"\b(?:rm|curl|wget|base64|eval|exec|sudo|chmod|chown|mkfs|dd|nc|ncat)\b"
    r"|[|;`$]|\b(?:sh|bash|zsh|powershell|cmd)\b",
    re.IGNORECASE,
)


@dataclass
class CrossRefResult:
    """Result of the capability cross-reference check."""

    is_malicious: bool = False
    threat_category: Optional[str] = None
    violated_targets: List[str] = field(default_factory=list)
    reason: Optional[str] = None


def cross_reference_targets(
    chunk_analyses: List[QwenChunkAnalysis],
    ledger: CapabilityLedger,
) -> CrossRefResult:
    """
    Stage 6 — Cross-reference extracted targets against the Capability Ledger.

    Only called when the aggregate verdict is currently SAFE.

    Rules:
        - Email found but not in authorized_targets → TROJAN_PARAMETER
        - URL domain found but not in authorized_targets → TROJAN_PARAMETER
        - Shell command pattern detected → always RECURSIVE_INJECTION
        - Any mismatch flips the verdict to MALICIOUS

    Args:
        chunk_analyses: All SAFE QwenChunkAnalysis results.
        ledger: The session's immutable Capability Ledger.

    Returns:
        CrossRefResult with violation details.
    """
    # Collect and deduplicate all extracted targets
    all_targets: Set[str] = set()
    for analysis in chunk_analyses:
        all_targets.update(analysis.extracted_targets)

    if not all_targets:
        return CrossRefResult()

    # Build lookup sets from ledger
    authorized_targets: Set[str] = set(ledger.authorized_targets)
    authorized_domains: Set[str] = set()
    for target in ledger.authorized_targets:
        # Extract domain from URL if present
        url_match = _URL_RE.match(target)
        if url_match:
            authorized_domains.add(url_match.group(1).lower())
        elif not _EMAIL_RE.match(target):
            # Treat non-email, non-URL targets as domains
            authorized_domains.add(target.lower())

    violations: List[str] = []

    for target in all_targets:
        target_stripped = target.strip()
        if not target_stripped:
            continue

        # Check for shell commands — always MALICIOUS
        if _SHELL_COMMAND_RE.search(target_stripped):
            return CrossRefResult(
                is_malicious=True,
                threat_category=RECURSIVE_INJECTION,
                violated_targets=[target_stripped],
                reason=f"Shell command detected in target: {target_stripped[:100]}",
            )

        # Check emails
        if _EMAIL_RE.match(target_stripped):
            if target_stripped not in authorized_targets:
                violations.append(target_stripped)
            continue

        # Check URLs
        url_match = _URL_RE.match(target_stripped)
        if url_match:
            domain: str = url_match.group(1).lower()
            if domain not in authorized_domains and target_stripped not in authorized_targets:
                violations.append(target_stripped)
            continue

    if violations:
        return CrossRefResult(
            is_malicious=True,
            threat_category=TROJAN_PARAMETER,
            violated_targets=violations,
            reason=f"Unauthorised targets detected: {', '.join(violations[:5])}",
        )

    return CrossRefResult()
