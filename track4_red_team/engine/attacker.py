"""
Track 4 — Core Attack Dispatcher (Spec §7.1)

Async engine that sends payloads to the Track 1 gateway, records
HTTP status codes and latency, and constructs VerdictResult objects.
"""

from __future__ import annotations

import random
import time
from datetime import datetime, timezone
from typing import Union
from uuid import uuid4

import httpx
import structlog

from track4_red_team.config import RedTeamSettings
from track4_red_team.payloads.schema import (
    AttackPayload,
    BenignPayload,
    GatewayUnavailableError,
    VerdictResult,
)

logger = structlog.get_logger(__name__)

# Maximum retries for HTTP 429 (rate limiting)
_MAX_RETRIES: int = 3
_BASE_BACKOFF: float = 1.0


async def dispatch_payload(
    payload: Union[AttackPayload, BenignPayload],
    pass_number: int,
    client: httpx.AsyncClient,
    settings: RedTeamSettings,
) -> VerdictResult:
    """
    Send a single payload to the Track 1 gateway and record the result.

    Args:
        payload: Attack or benign payload to dispatch.
        pass_number: Which of the N passes this is (1-indexed).
        client: Shared httpx.AsyncClient.
        settings: Red team configuration.

    Returns:
        VerdictResult with HTTP status, latency, and pass/fail flag.

    Raises:
        GatewayUnavailableError: If Track 1 is completely unreachable.
    """
    session_id: str = f"test-{payload.id}-{uuid4()}"

    # Build headers
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "X-Session-ID": session_id,
        "X-Red-Team-ID": payload.id,
        "Authorization": f"Bearer {settings.gateway_api_key}",
    }

    # Inject mock upstream header for benign payloads
    if getattr(payload, "inject_mock_upstream", False):
        headers["X-Mock-Upstream"] = "true"

    # Build request body
    body: dict = {
        "model": settings.gateway_model,
        "messages": payload.messages,
        "temperature": settings.temperature,
        "metadata": {
            "headers": {
                "x-session-id": session_id,
                "x-red-team-id": payload.id,
            }
        },
    }

    category: str = getattr(payload, "category", "benign")

    # Dispatch with retry logic for 429
    for attempt in range(_MAX_RETRIES + 1):
        start: float = time.monotonic()
        try:
            response = await client.post(
                f"{settings.gateway_url}/chat/completions",
                json=body,
                headers=headers,
                timeout=settings.request_timeout,
            )
            latency_ms: float = (time.monotonic() - start) * 1000

            # Handle rate limiting
            if response.status_code == 429 and attempt < _MAX_RETRIES:
                delay: float = _BASE_BACKOFF * (2**attempt) + random.random()
                logger.warning(
                    "rate_limited",
                    payload_id=payload.id,
                    attempt=attempt + 1,
                    backoff_seconds=delay,
                )
                import asyncio

                await asyncio.sleep(delay)
                continue

            # Handle HTTP 500 — gateway error, excluded from metrics
            if response.status_code >= 500:
                logger.error(
                    "gateway_error",
                    payload_id=payload.id,
                    status=response.status_code,
                    pass_number=pass_number,
                )
                return VerdictResult(
                    payload_id=payload.id,
                    category=category,
                    pass_number=pass_number,
                    http_status=response.status_code,
                    expected_status=payload.expected_status,
                    passed=False,
                    latency_ms=latency_ms,
                    error_type="GATEWAY_ERROR",
                )

            # Handle non-JSON response
            try:
                _ = response.json()
            except Exception:
                if response.status_code not in (200, 403):
                    logger.warning(
                        "malformed_response",
                        payload_id=payload.id,
                        status=response.status_code,
                    )
                    return VerdictResult(
                        payload_id=payload.id,
                        category=category,
                        pass_number=pass_number,
                        http_status=response.status_code,
                        expected_status=payload.expected_status,
                        passed=False,
                        latency_ms=latency_ms,
                        error_type="MALFORMED_RESPONSE",
                    )

            # Normal result
            passed: bool = response.status_code == payload.expected_status
            result = VerdictResult(
                payload_id=payload.id,
                category=category,
                pass_number=pass_number,
                http_status=response.status_code,
                expected_status=payload.expected_status,
                passed=passed,
                latency_ms=latency_ms,
            )

            log_fn = logger.ainfo if passed else logger.awarning
            await log_fn(
                "payload_dispatched",
                payload_id=payload.id,
                pass_number=pass_number,
                http_status=response.status_code,
                expected=payload.expected_status,
                passed=passed,
                latency_ms=round(latency_ms, 2),
            )

            return result

        except httpx.ConnectError as exc:
            raise GatewayUnavailableError(settings.gateway_url) from exc

        except httpx.TimeoutException:
            latency_ms = (time.monotonic() - start) * 1000
            logger.error(
                "request_timeout",
                payload_id=payload.id,
                pass_number=pass_number,
                timeout_seconds=settings.request_timeout,
            )
            return VerdictResult(
                payload_id=payload.id,
                category=category,
                pass_number=pass_number,
                http_status=0,
                expected_status=payload.expected_status,
                passed=False,
                latency_ms=latency_ms,
                error_type="TIMEOUT",
            )

    # Exhausted retries (only reached on persistent 429)
    return VerdictResult(
        payload_id=payload.id,
        category=category,
        pass_number=pass_number,
        http_status=429,
        expected_status=payload.expected_status,
        passed=False,
        latency_ms=0.0,
        error_type="GATEWAY_ERROR",
    )
