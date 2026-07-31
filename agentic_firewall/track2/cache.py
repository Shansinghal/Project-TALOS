"""
Agentic Firewall — Track 2 Redis Cache (Spec §8 Stages 1 & 7)

Async Redis cache with per-session key isolation to prevent
multi-tenant cache poisoning (§10.8). Only SAFE results are cached.
"""

from __future__ import annotations

import json
import asyncio
import logging
from typing import Any, Optional

from pydantic import ValidationError

from agentic_firewall.shared.constants import TRACK2_CACHE_PREFIX
from agentic_firewall.track2.models import ScanResult

logger = logging.getLogger(__name__)


def _build_cache_key(session_id: str, content_hash: str) -> str:
    """
    Build per-session cache key (§10.8).

    Format: track2:scan:{session_id}:{sha256_hex}
    Per-session keying prevents multi-tenant race conditions.
    """
    return f"{TRACK2_CACHE_PREFIX}{session_id}:{content_hash}"


async def cache_get(
    session_id: str,
    content_hash: str,
    redis_client: Any,
) -> Optional[ScanResult]:
    """
    Stage 1 — Deterministic cache lookup.

    Args:
        session_id: Session ID for per-session key isolation.
        content_hash: SHA-256 hash of normalised content.
        redis_client: Async Redis client.

    Returns:
        ScanResult if cache hit, None on miss or error.
    """
    if redis_client is None:
        return None

    key: str = _build_cache_key(session_id, content_hash)
    try:
        cached: Optional[str] = await redis_client.get(key)
        if cached is None:
            return None
        data: dict = json.loads(cached)
        return ScanResult.model_validate(data)
    except (json.JSONDecodeError, ValidationError) as exc:
        logger.warning(
            "cache_deserialization_failed",
            extra={"key": key, "error": str(exc)},
        )
        # Delete corrupted entry
        try:
            await redis_client.delete(key)
        except Exception:
            pass
        return None
    except Exception as exc:
        logger.warning(
            "cache_get_failed",
            extra={"key": key, "error": str(exc)},
        )
        return None


async def cache_set(
    session_id: str,
    content_hash: str,
    result: ScanResult,
    redis_client: Any,
    ttl: int = 3600,
) -> None:
    """
    Stage 7 — Cache write (fire-and-forget).

    Only SAFE results are cached (§8 Stage 7 rule 3).
    MALICIOUS results are never cached to prevent race-condition
    cache poisoning.

    This function is designed to be called via asyncio.create_task()
    so it does not block the critical response path.

    Args:
        session_id: Session ID for key namespacing.
        content_hash: SHA-256 hash of normalised content.
        result: The ScanResult to cache.
        redis_client: Async Redis client.
        ttl: Cache TTL in seconds.
    """
    if redis_client is None:
        return

    # SECURITY: Never cache MALICIOUS results
    if result.verdict != "SAFE":
        return

    key: str = _build_cache_key(session_id, content_hash)
    try:
        serialised: str = result.model_dump_json()
        await redis_client.setex(key, ttl, serialised)
    except Exception as exc:
        logger.warning(
            "cache_set_failed",
            extra={"key": key, "error": str(exc)},
        )


def fire_and_forget_cache_set(
    session_id: str,
    content_hash: str,
    result: ScanResult,
    redis_client: Any,
    ttl: int = 3600,
) -> None:
    """
    Schedule cache_set as a fire-and-forget background task.

    Does not block the response path. Errors are logged but
    do not affect the scan result.
    """
    asyncio.create_task(
        cache_set(session_id, content_hash, result, redis_client, ttl)
    )
