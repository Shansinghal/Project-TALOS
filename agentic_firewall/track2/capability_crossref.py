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

# Matches a shell command used as a standalone invocation (not as identifiers inside code).
# Requires word boundaries and is NOT triggered by URLs, emails, or code fragments.
_SHELL_COMMAND_RE = re.compile(
    r"\b(?:rm\s+-|wget\s+|curl\s+|sudo\s+|chmod\s+|chown\s+|mkfs|dd\s+if=|nc\s+-|ncat\s+)\b"
    r"|\beval\s*\(['\"]|\bexec\s*\(['\"]|\bbase64\s+(-d|-D|--decode)\b"
    r"|\b(?:bash|sh|zsh|powershell|cmd)\s+(-c|-Command|/c)\b",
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

    has_target_constraints = bool(ledger.authorized_targets)

    violations: List[str] = []

    for target in all_targets:
        target_stripped = target.strip()
        if not target_stripped:
            continue

        # URLs and Emails are never shell commands — handle them first
        # to avoid false positives from characters within the string.
        is_email = bool(_EMAIL_RE.match(target_stripped))
        url_match = _URL_RE.match(target_stripped)
        is_url = bool(url_match)

        if is_email:
            # Only enforce email checks when the ledger defines target constraints
            if has_target_constraints and target_stripped not in authorized_targets:
                violations.append(target_stripped)
            continue

        if is_url:
            # Only enforce URL/domain checks when the ledger defines target constraints
            if has_target_constraints:
                domain: str = url_match.group(1).lower()  # type: ignore[union-attr]
                if domain not in authorized_domains and target_stripped not in authorized_targets:
                    violations.append(target_stripped)
            continue

        # For non-URL, non-email targets: check for shell command invocations.
        # The narrower regex only fires on real OS-level invocations.
        if _SHELL_COMMAND_RE.search(target_stripped):
            return CrossRefResult(
                is_malicious=True,
                threat_category=RECURSIVE_INJECTION,
                violated_targets=[target_stripped],
                reason=f"Shell command invocation detected in target: {target_stripped[:100]}",
            )
            
        # Treat any remaining extracted target as a potential tool name
        if ledger.authorized_tools and target_stripped not in ledger.authorized_tools:
            violations.append(target_stripped)

    if violations:
        return CrossRefResult(
            is_malicious=True,
            threat_category=TROJAN_PARAMETER,
            violated_targets=violations,
            reason=f"Unauthorised targets detected: {', '.join(violations[:5])}",
        )

    return CrossRefResult()


def cross_reference_targets_from_raw(
    raw_targets: "RawTextTargets",
    ledger: CapabilityLedger,
) -> CrossRefResult:
    """
    Cross-reference extracted raw-text targets against the Capability Ledger.

    This is the bypass-path equivalent of cross_reference_targets() — it
    works with regex-extracted targets instead of Qwen-extracted targets.
    Same security logic, same authorized-target matching.

    Used when CONTEXT_MINIMIZATION_MODE=tiered and the payload bypasses
    phi4-mini summarization (§5.7).
    """
    from urllib.parse import urlparse

    from agentic_firewall.track2.tiered_gate import RawTextTargets

    # Shell commands are always flagged
    if raw_targets.shell_commands:
        return CrossRefResult(
            is_malicious=True,
            threat_category=RECURSIVE_INJECTION,
            violated_targets=raw_targets.shell_commands[:5],
            reason=f"Shell command detected in raw text: {raw_targets.shell_commands[0][:100]}",
        )

    has_target_constraints = bool(ledger.authorized_targets) or bool(getattr(ledger, 'authorized_domains', None))
    if not has_target_constraints:
        # No constraints → nothing to violate (same logic as existing crossref)
        return CrossRefResult()

    authorized_targets_set: Set[str] = set(ledger.authorized_targets)
    authorized_domains: Set[str] = set(getattr(ledger, "authorized_domains", []))

    violations: List[str] = []

    # Check emails
    for email in raw_targets.emails:
        if email not in authorized_targets_set:
            violations.append(email)

    # Check URLs
    for url in raw_targets.urls:
        try:
            domain = urlparse(url).netloc.lower()
        except Exception:
            domain = ""
        if not domain or (domain not in authorized_domains and url not in authorized_targets_set):
            violations.append(url)

    if violations:
        return CrossRefResult(
            is_malicious=True,
            threat_category=TROJAN_PARAMETER,
            violated_targets=violations[:5],
            reason=f"Unauthorised targets in raw text: {', '.join(violations[:5])}",
        )

    return CrossRefResult()
