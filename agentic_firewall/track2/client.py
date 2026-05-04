"""
Agentic Firewall — Track 2 Stub Client (Spec Section 15)

Async HTTP client interface to the Track 2 Quarantined Engine service.
Currently a STUB returning mock data that conforms to the ScanVerdict
data contract (Spec §9.2).

# REPLACE WITH TRACK 2 HTTP CALL
"""

from __future__ import annotations

from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict


# REPLACE WITH TRACK 2 HTTP CALL
async def semantic_scan(
    content: str,
    ledger: CapabilityLedger,
) -> ScanVerdict:
    """
    Perform semantic analysis of content against the Capability Ledger.

    STUB IMPLEMENTATION — returns a safe verdict with a truncated
    summary of the input content. Replace with an async HTTP call
    to the Track 2 FastAPI microservice when Track 2 is built.

    Args:
        content: The text content to scan for malicious patterns.
        ledger: The session's Capability Ledger for cross-referencing
                authorized tools, targets, and domains.

    Returns:
        ScanVerdict indicating whether the content is malicious,
        with a sanitized summary if safe.
    """
    # REPLACE WITH TRACK 2 HTTP CALL
    return ScanVerdict(
        is_malicious=False,
        confidence_score=0.0,
        sanitized_summary=f"[STUB SUMMARY] {content[:100]}",
        chunks_analyzed=1,
        cache_hit=False,
        reason="STUB",
    )
