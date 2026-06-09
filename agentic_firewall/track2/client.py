"""
Agentic Firewall — Track 2 HTTP Client (Track 1 Integration)

Replaces the previous stub with a real async HTTP client that calls
the Track 2 Semantic Bouncer microservice at POST /scan.

Maps ScanResult (Track 2) → ScanVerdict (Track 1).
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import httpx
import structlog

from agentic_firewall.config import get_settings
from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict

logger = structlog.get_logger(__name__)


async def semantic_scan(
    content: str,
    ledger: CapabilityLedger,
) -> ScanVerdict:
    """
    Send content to Track 2 for semantic analysis.

    Builds a ScanRequest, POSTs to the Track 2 microservice,
    and maps the ScanResult back to Track 1's ScanVerdict model.

    Args:
        content: The text content to scan.
        ledger: The session's Capability Ledger.

    Returns:
        ScanVerdict conforming to Track 1's data contract.
    """
    settings = get_settings()
    request_id: str = str(uuid4())

    # Build ScanRequest payload
    payload: dict = {
        "session_id": ledger.session_id,
        "tool_name": "unknown",  # Track 1 doesn't track tool_name yet
        "raw_content": content,
        "content_encoding": "utf-8",
        "request_id": request_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    # POST to Track 2
    url: str = f"{settings.track2_service_url}/scan"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                url,
                json=payload,
                headers={
                    "X-Firewall-Token": getattr(
                        settings, "firewall_internal_secret",
                        "change-me-to-a-secure-secret",
                    ),
                    "Content-Type": "application/json",
                },
            )
    except httpx.ConnectError as exc:
        await logger.acritical(
            "track2_connection_failed",
            url=url,
            request_id=request_id,
            error=str(exc),
        )
        # Fail-secure: treat connection failure as scan failure
        return ScanVerdict(
            is_malicious=True,
            confidence_score=1.0,
            threat_category="UNKNOWN_THREAT",
            reason=f"Track 2 unreachable: {exc}",
            chunks_analyzed=0,
            cache_hit=False,
        )
    except Exception as exc:
        await logger.acritical(
            "track2_request_failed",
            url=url,
            request_id=request_id,
            error=str(exc),
        )
        return ScanVerdict(
            is_malicious=True,
            confidence_score=1.0,
            threat_category="UNKNOWN_THREAT",
            reason=f"Track 2 error: {exc}",
            chunks_analyzed=0,
            cache_hit=False,
        )

    # Handle non-200 responses
    if response.status_code != 200:
        await logger.awarning(
            "track2_non_200",
            status_code=response.status_code,
            request_id=request_id,
        )
        return ScanVerdict(
            is_malicious=True,
            confidence_score=1.0,
            threat_category="UNKNOWN_THREAT",
            reason=f"Track 2 returned HTTP {response.status_code}",
            chunks_analyzed=0,
            cache_hit=False,
        )

    # Parse ScanResult and map to ScanVerdict
    try:
        data: dict = response.json()
        return ScanVerdict(
            is_malicious=data["verdict"] == "MALICIOUS",
            confidence_score=data.get("confidence", 0.0),
            threat_category=data.get("threat_category"),
            reason=data.get("threat_detail", data.get("verdict")),
            sanitized_summary=data.get("sanitised_summary"),
            chunks_analyzed=data.get("chunks_analysed", 0),
            cache_hit=data.get("cache_hit", False),
        )
    except (KeyError, TypeError, ValueError) as exc:
        await logger.acritical(
            "track2_response_parse_failed",
            request_id=request_id,
            error=str(exc),
        )
        return ScanVerdict(
            is_malicious=True,
            confidence_score=1.0,
            threat_category="UNKNOWN_THREAT",
            reason=f"Track 2 response parsing failed: {exc}",
            chunks_analyzed=0,
            cache_hit=False,
        )
