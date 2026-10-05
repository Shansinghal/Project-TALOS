"""
Agentic Firewall — Track 2 HTTP Client (Track 1 Integration)

Async HTTP client that calls the Track 2 Semantic Bouncer
microservice at POST /scan. Reuses a module-level httpx.AsyncClient
initialized at startup to avoid per-request connection pool exhaustion
(Spec §10.9, §11).

Maps ScanResult (Track 2) → ScanVerdict (Track 1).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
from uuid import uuid4

import httpx
import structlog

from agentic_firewall.config import get_settings
from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict

logger = structlog.get_logger(__name__)

# Module-level HTTP client — injected at startup via configure()
_http_client: Optional[httpx.AsyncClient] = None


def _telemetry_ms(value: Any) -> Optional[float]:
    """Return a non-negative float for a timing field, else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if value >= 0 else None


def configure(http_client: httpx.AsyncClient) -> None:
    """Inject the shared httpx.AsyncClient created during app lifespan.

    This ensures connection pooling with HTTP/2 multiplexing is reused
    across all Track 2 scan requests (Spec §10.9, §11).
    """
    global _http_client
    _http_client = http_client


async def semantic_scan(
    content: str,
    ledger: CapabilityLedger,
) -> ScanVerdict:
    """
    Send content to Track 2 for semantic analysis.

    Builds a ScanRequest, POSTs to the Track 2 microservice,
    and maps the ScanResult back to Track 1's ScanVerdict model.

    Uses the module-level httpx.AsyncClient initialized at startup.
    Falls back to creating an ephemeral client if not configured
    (e.g., during testing), but logs a warning.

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

    url: str = f"{settings.track2_service_url}/scan"
    headers: dict = {
        "X-Firewall-Token": settings.firewall_internal_secret,
        "Content-Type": "application/json",
    }

    # Use the shared client, or fall back with a warning
    client: Optional[httpx.AsyncClient] = _http_client
    close_after: bool = False

    if client is None:
        await logger.awarning(
            "track2_client_not_configured",
            reason="Creating ephemeral httpx client — "
                   "connection pooling disabled. Call track2.client.configure() "
                   "during lifespan startup.",
        )
        client = httpx.AsyncClient(timeout=15.0)
        close_after = True

    try:
        response = await client.post(url, json=payload, headers=headers)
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
            track2_request_id=request_id,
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
            track2_request_id=request_id,
        )
    finally:
        if close_after and client is not None:
            await client.aclose()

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
            track2_request_id=request_id,
        )

    # Parse ScanResult and map to ScanVerdict
    try:
        data: dict = response.json()
        return ScanVerdict(
            is_malicious=data["verdict"] == "MALICIOUS",
            confidence_score=data.get("confidence", 0.0),
            threat_category=data.get("threat_category"),
            reason=data.get("threat_detail") or data.get("verdict") or "SAFE",
            sanitized_summary=data.get("sanitised_summary"),
            chunks_analyzed=data.get("chunks_analysed", 0),
            cache_hit=data.get("cache_hit", False),
            # Telemetry only: a bad value becomes None, never a verdict change.
            track2_request_id=request_id,
            track2_scan_latency_ms=_telemetry_ms(data.get("scan_latency_ms")),
            track2_queue_wait_ms=_telemetry_ms(data.get("queue_wait_ms")),
            track2_chunk_inference_ms=_telemetry_ms(data.get("chunk_inference_ms")),
            track2_final_pass_inference_ms=_telemetry_ms(
                data.get("final_pass_inference_ms")
            ),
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
            track2_request_id=request_id,
        )
