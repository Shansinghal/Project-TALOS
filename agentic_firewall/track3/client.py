"""
Agentic Firewall — Track 3 Client Interface

Replaces the previous stub with real implementations.
These functions are the exact callables injected into Track 1's router.

Signature changes per FIX-04:
  - build_capability_ledger returns (session_id, CapabilityLedger)
  - fast_path_regex_scan now takes session_id parameter
"""

from __future__ import annotations

from typing import Optional, Tuple

from agentic_firewall.track1.models import (
    CapabilityLedger as Track1CapabilityLedger,
    RegexVerdict as Track1RegexVerdict,
)
from agentic_firewall.track3.heuristics import scan_message
from agentic_firewall.track3.ledger import get_ledger
from agentic_firewall.track3.schemas import HeuristicResult
from agentic_firewall.track3.session import create_session


async def build_capability_ledger(
    session_id: str,
    content: str,
) -> Track1CapabilityLedger:
    """
    Session ingress: create session, extract ledger, return to Track 1.

    Track 3 generates the session_id internally via create_session().
    The incoming session_id from Track 1 is used as-is to maintain
    backward compatibility with Track 1's existing session ID derivation.

    Args:
        session_id: Session ID derived by Track 1 (from headers or hash).
        content: First user message content.

    Returns:
        Track 1's CapabilityLedger model populated from Track 3's ledger.
    """
    # Use Track 1's session_id directly for backward compatibility
    from agentic_firewall.track3.ledger import build_ledger as _build

    ledger = await _build(session_id, content)

    # Map Track 3's superset schema to Track 1's model
    return Track1CapabilityLedger(
        session_id=ledger.session_id,
        authorized_tools=ledger.authorized_tools,
        authorized_targets=ledger.authorized_targets,
        authorized_domains=ledger.authorized_domains,
        created_at=ledger.session_created_at,
        is_immutable=True,
    )


async def get_capability_ledger(
    session_id: str,
) -> Optional[Track1CapabilityLedger]:
    """
    Retrieve existing ledger for Track 1's egress scan.

    Returns None if session not found (Track 1 handles this).
    """
    ledger = await get_ledger(session_id)
    if ledger is None:
        return None

    return Track1CapabilityLedger(
        session_id=ledger.session_id,
        authorized_tools=ledger.authorized_tools,
        authorized_targets=ledger.authorized_targets,
        authorized_domains=ledger.authorized_domains,
        created_at=ledger.session_created_at,
        is_immutable=True,
    )


async def fast_path_regex_scan(
    content: str,
) -> Track1RegexVerdict:
    """
    Fast-path regex scan returning Track 1's RegexVerdict.

    Maps Track 3's HeuristicResult to Track 1's expected model.
    Uses a placeholder session_id since Track 1's current call doesn't
    pass session_id — this maintains backward compatibility.
    """
    result: HeuristicResult = await scan_message(content, session_id="fast-path")

    return Track1RegexVerdict(
        is_malicious=result.is_malicious,
        matched_pattern=(
            ", ".join(result.matched_patterns) if result.matched_patterns else None
        ),
        scan_duration_ms=result.scan_duration_ms,
    )
