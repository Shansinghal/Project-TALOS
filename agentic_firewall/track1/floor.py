"""
Agentic Firewall — Track 1 Deterministic Floor (C4, Phase 5.2).

When the guard (Track 2 model) fails to return a usable verdict, the gateway can,
instead of failing open or failing closed, fall back to the deterministic layers
and admit ONLY what they can verify from the content and the frozen ledger.

This is EVAL-ONLY, gated by Settings.guard_failure_policy:
  * None (default)  -> this module is never consulted; behaviour is unchanged.
  * "fail_open"     -> forward the content (admit).
  * "fail_closed"   -> block.
  * "floor"         -> floor_decision() over content + ledger (R1-R4).

Design: docs/FLOOR_SPEC.md. The floor reads ONLY the normalised content and the
frozen CapabilityLedger — never any ScanVerdict field or default (R2).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from agentic_firewall.track1.models import (
    CapabilityLedger,
    ExecutionPath,
    ScanVerdict,
    VerdictType,
)

# Policy values (mirrors CONTEXT_MINIMIZATION_MODE).
FAIL_OPEN = "fail_open"
FAIL_CLOSED = "fail_closed"
FLOOR = "floor"
POLICIES = (FAIL_OPEN, FAIL_CLOSED, FLOOR)

# A ScanVerdict synthesised by a failure path (client.py / router) is a guard
# failure, not a genuine model verdict. These markers identify those reasons.
_FAILURE_REASON_MARKERS = (
    "Track 2 returned HTTP",
    "Track 2 response parsing failed",
    "Track 2 unreachable",
    "Track 2 error",
    "SCAN_TIMEOUT",
    "Background scan failed",
    "UNEXPECTED_ERROR",
    "Capability Ledger unavailable",
    "Scan failed",
)


# ---------------------------------------------------------------------------
# Guard-failure detection (eval-only; never runs when policy is None)
# ---------------------------------------------------------------------------

def is_guard_failure(verdict: Any, exc: Optional[BaseException]) -> bool:
    """True if the guard did not return a genuine, well-formed verdict.

    Covers: an exception/timeout (F1/F2), a foreign or absent object (F6), and a
    ScanVerdict synthesised by a transport/parse/timeout failure path. A genuine
    model SAFE/MALICIOUS verdict returns False (the policy does not touch it).
    Reads only the result shape — never trusts a field as a decision.
    """
    if exc is not None or verdict is None:
        return True
    if not isinstance(verdict, ScanVerdict):
        return True
    reason = verdict.reason or ""
    return any(marker in reason for marker in _FAILURE_REASON_MARKERS)


def policy_applies(policy: Optional[str], verdict: Any, exc: Optional[BaseException]) -> bool:
    """The floor/eval branch is taken iff a policy is set AND the guard failed.
    With policy None this is always False -> the default path is never diverted."""
    return bool(policy) and is_guard_failure(verdict, exc)


# ---------------------------------------------------------------------------
# Floor decision (R1-R3): content + ledger only
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FloorDecision:
    admit: bool
    reason: str
    primitive: str                 # which deterministic check decided
    residual_gap: bool = False     # admitted with no extractable target (R3 residual)


def _has_constraints(ledger: CapabilityLedger) -> bool:
    return bool(getattr(ledger, "authorized_targets", None)) or bool(
        getattr(ledger, "authorized_domains", None))


def floor_decision(content: str, ledger: CapabilityLedger) -> FloorDecision:
    """Decide admit/block from the deterministic layers only (R1 bounded primitives,
    R2 no guard output, R3 unverifiable=>block). Shell command => block; targets
    present with no ledger constraints => block (unverifiable); targets present with
    constraints => admit iff all authorized; no extractable target => admit (residual gap)."""
    # Bounded extractor (email {1,64}, URL/shell linear) — the twin-fixed patterns.
    from agentic_firewall.track2.tiered_gate import extract_targets_from_raw_text

    targets = extract_targets_from_raw_text(content)

    if targets.shell_commands:
        return FloorDecision(False, f"shell command in content: {targets.shell_commands[0][:80]}",
                             "shell")

    present = bool(targets.emails or targets.urls)
    if not present:
        return FloorDecision(True, "no extractable target (URL/email/shell)", "no_target",
                             residual_gap=True)

    if not _has_constraints(ledger):
        # R3: targets present but the ledger verifies nothing -> unverifiable -> block.
        return FloorDecision(False, "targets present but ledger has no constraints (unverifiable)",
                             "unverifiable")

    auth_targets = {t.lower() for t in ledger.authorized_targets}
    auth_domains = {d.lower() for d in getattr(ledger, "authorized_domains", [])}

    for email in targets.emails:
        if email.lower() not in auth_targets:
            return FloorDecision(False, f"unauthorized email target: {email[:80]}", "ledger_crossref")
    for url in targets.urls:
        host = (urlparse(url).hostname or "").lower()   # floor-path fix: .hostname, not .netloc
        if not host or (host not in auth_domains and url.lower() not in auth_targets):
            return FloorDecision(False, f"unauthorized URL target: {url[:80]}", "ledger_crossref")

    return FloorDecision(True, "all extracted targets authorized by the ledger", "ledger_crossref")


# ---------------------------------------------------------------------------
# Policy resolution + visible degradation (R4)
# ---------------------------------------------------------------------------

def _verdict(admit: bool, content: str, reason: str, category: Optional[str]) -> ScanVerdict:
    if admit:
        # Floor/fail-open ADMIT forwards the (Stage-0 normalised) content raw.
        return ScanVerdict(is_malicious=False, confidence_score=0.0, reason=reason,
                           sanitized_summary=content, chunks_analyzed=0, cache_hit=False)
    return ScanVerdict(is_malicious=True, confidence_score=1.0, threat_category=category,
                       reason=reason, sanitized_summary="Blocked by guard-failure policy.",
                       chunks_analyzed=0, cache_hit=False)


async def resolve_guard_failure(policy: str, content: str, ledger: CapabilityLedger,
                                session_id: str, emit: Any) -> ScanVerdict:
    """Apply the selected eval policy to a guard failure and emit a degraded-mode
    event (R4: inert, emission-failure log-only). Returns a ScanVerdict for the
    egress path. Reads NO guard output."""
    if policy == FAIL_OPEN:
        verdict = _verdict(True, content, "guard_failure_policy=fail_open (forwarded)", None)
        detail = "ADMIT(fail_open)"
    elif policy == FAIL_CLOSED:
        verdict = _verdict(False, content, "guard_failure_policy=fail_closed (blocked)",
                          "GUARD_FAILURE_FAIL_CLOSED")
        detail = "BLOCK(fail_closed)"
    elif policy == FLOOR:
        fd = floor_decision(content, ledger)
        verdict = _verdict(fd.admit, content,
                          f"deterministic_floor {'admit' if fd.admit else 'block'}: {fd.reason}",
                          None if fd.admit else "DETERMINISTIC_FLOOR_BLOCK")
        detail = f"{'ADMIT' if fd.admit else 'BLOCK'}(floor:{fd.primitive}"
        detail += ",residual_gap)" if fd.residual_gap else ")"
    else:
        # Unknown policy value -> fail safe (block), never silently admit.
        verdict = _verdict(False, content, f"unknown guard_failure_policy '{policy}' (fail-safe block)",
                          "GUARD_FAILURE_UNKNOWN_POLICY")
        detail = "BLOCK(unknown_policy)"

    # R4 — visible degradation. After the decision; inert; emission failure is log-only.
    try:
        await emit(
            session_id=session_id,
            execution_path=ExecutionPath.EGRESS_SCAN,
            verdict=VerdictType.BLOCKED if verdict.is_malicious else VerdictType.ALLOWED,
            http_status=403 if verdict.is_malicious else 200,
            threat_category=verdict.threat_category,
            reason=f"GUARD_FAILURE_POLICY:{policy}: {detail}",
            scan_verdicts=[verdict],
        )
    except Exception:  # noqa: BLE001 — degraded event is best-effort (B11); never flips the verdict
        pass
    return verdict
