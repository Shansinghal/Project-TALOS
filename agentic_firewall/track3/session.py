"""
Agentic Firewall — Track 3 Session Lifecycle (Spec §3.2, §7)

Create, renew, revoke sessions and manage security events.
Background orphan cleanup with exception guard (FIX-08).
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import List, Optional

import redis.asyncio as aioredis

from agentic_firewall.shared.constants import (
    TRACK3_SESSION_PREFIX,
    TRACK3_LEDGER_SUFFIX,
    TRACK3_META_SUFFIX,
    TRACK3_EVENTS_SUFFIX,
    SecurityEventType,
)
from agentic_firewall.track3.config import get_track3_settings
from agentic_firewall.track3.ledger import build_ledger
from agentic_firewall.track3.redis_client import (
    get_client,
    safe_get,
    safe_set,
    safe_expire,
    safe_delete,
)
from agentic_firewall.track3.schemas import (
    CapabilityLedger,
    SecurityEvent,
    SessionMetadata,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Key Helpers
# ---------------------------------------------------------------------------

def _meta_key(session_id: str) -> str:
    return f"{TRACK3_SESSION_PREFIX}{session_id}{TRACK3_META_SUFFIX}"


def _events_key(session_id: str) -> str:
    return f"{TRACK3_SESSION_PREFIX}{session_id}{TRACK3_EVENTS_SUFFIX}"


def _ledger_key(session_id: str) -> str:
    return f"{TRACK3_SESSION_PREFIX}{session_id}{TRACK3_LEDGER_SUFFIX}"


# ---------------------------------------------------------------------------
# Session CRUD
# ---------------------------------------------------------------------------

async def create_session(raw_prompt_text: str) -> str:
    """
    Create a new session: generate UUID4, build ledger, write metadata.

    Args:
        raw_prompt_text: First user message.

    Returns:
        Generated session_id (UUID4 string).

    Raises:
        ExtractionTimeoutError: Ollama timed out.
        ExtractionValidationError: Extraction failed.
        RedisUnavailableError: Redis write failed.
    """
    settings = get_track3_settings()
    session_id = str(uuid.uuid4())

    # Build and write ledger (includes Ollama extraction)
    await build_ledger(session_id, raw_prompt_text)

    # Write session metadata
    now = datetime.now(timezone.utc)
    meta = SessionMetadata(
        session_id=session_id,
        created_at=now,
        last_activity=now,
    )
    await safe_set(
        _meta_key(session_id),
        meta.model_dump_json(),
        ttl=settings.afw_session_ttl,
    )

    logger.info(
        "session_created",
        extra={"session_id": session_id},
    )
    return session_id


async def renew_session_ttl(session_id: str) -> None:
    """
    Slide TTL on all session keys.

    Enforces hard ceiling: if session age exceeds AFW_MAX_SESSION_TTL,
    the renewal is rejected and the session is revoked.
    """
    settings = get_track3_settings()

    # Check hard ceiling
    raw_meta = await safe_get(_meta_key(session_id))
    if raw_meta:
        try:
            meta = SessionMetadata.model_validate_json(raw_meta)
            session_age = (datetime.now(timezone.utc) - meta.created_at).total_seconds()
            if session_age >= settings.afw_max_session_ttl:
                logger.warning(
                    "session_hard_ceiling_reached",
                    extra={"session_id": session_id, "age_seconds": session_age},
                )
                await revoke_session(session_id)
                return
        except Exception:
            pass

    # Slide TTL on all keys
    ttl = settings.afw_session_ttl
    for suffix in [TRACK3_LEDGER_SUFFIX, TRACK3_META_SUFFIX, TRACK3_EVENTS_SUFFIX]:
        key = f"{TRACK3_SESSION_PREFIX}{session_id}{suffix}"
        await safe_expire(key, ttl)


async def revoke_session(session_id: str) -> None:
    """
    Delete all keys for a session using cursor-based SCAN + DEL.

    Never uses KEYS * in production. No-op for nonexistent sessions.
    """
    try:
        client = get_client()
    except Exception:
        logger.error("revoke_session_no_redis", extra={"session_id": session_id})
        return

    prefix = f"{TRACK3_SESSION_PREFIX}{session_id}:"
    keys_to_delete: List[str] = []

    try:
        cursor: int = 0
        while True:
            cursor, keys = await client.scan(
                cursor=cursor,
                match=f"{prefix}*",
                count=100,
            )
            keys_to_delete.extend(keys)
            if cursor == 0:
                break
    except aioredis.RedisError as exc:
        logger.error(
            "revoke_session_scan_failed",
            extra={"session_id": session_id, "error": str(exc)},
        )
        return

    if keys_to_delete:
        await safe_delete(*keys_to_delete)

    # Log revocation event (may fail if session already gone — that's OK)
    await log_security_event(
        session_id,
        SecurityEvent(
            event_type=SecurityEventType.SESSION_REVOKED,
            session_id=session_id,
            timestamp=datetime.now(timezone.utc),
        ),
    )
    logger.info(
        "session_revoked",
        extra={"session_id": session_id, "keys_deleted": len(keys_to_delete)},
    )


# ---------------------------------------------------------------------------
# Security Events
# ---------------------------------------------------------------------------

async def log_security_event(session_id: str, event: SecurityEvent) -> None:
    """Append security event to session's Redis event list."""
    key = _events_key(session_id)
    settings = get_track3_settings()
    try:
        client = get_client()
        await client.rpush(key, event.model_dump_json())
        await client.expire(key, settings.afw_session_ttl)
    except Exception as exc:
        logger.error(
            "log_security_event_failed",
            extra={"session_id": session_id, "error": str(exc)},
        )


async def get_security_events(session_id: str) -> List[SecurityEvent]:
    """Read all security events for a session (Track 4 interface)."""
    key = _events_key(session_id)
    try:
        client = get_client()
        raw_list = await client.lrange(key, 0, -1)
        return [SecurityEvent.model_validate_json(item) for item in raw_list]
    except Exception as exc:
        logger.error(
            "get_security_events_failed",
            extra={"session_id": session_id, "error": str(exc)},
        )
        return []


# ---------------------------------------------------------------------------
# Background Orphan Cleanup (FIX-08)
# ---------------------------------------------------------------------------

async def cleanup_orphans() -> None:
    """
    Background coroutine: runs every 300s to detect orphan Redis keys.

    FIX-08: Internal exception guard ensures loop continues after errors.
    """
    settings = get_track3_settings()

    while True:
        try:
            client = get_client()
            cursor: int = 0

            while True:
                cursor, keys = await client.scan(
                    cursor=cursor,
                    match=f"{TRACK3_SESSION_PREFIX}*",
                    count=200,
                )
                for key in keys:
                    parts = key.split(":")
                    # Key format: afw:session:{session_id}:{suffix}
                    if len(parts) >= 4:
                        session_id = parts[2]
                        meta_key = _meta_key(session_id)
                        meta_exists = await safe_get(meta_key)
                        if meta_exists is None and key != meta_key:
                            logger.warning(
                                "ORPHAN_KEY",
                                extra={"key": key, "session_id": session_id},
                            )
                            if settings.afw_orphan_auto_delete:
                                await safe_delete(key)

                if cursor == 0:
                    break

        except Exception as exc:
            logger.error(
                "CLEANUP_ORPHANS_ERROR",
                extra={"error": str(exc)},
            )
        finally:
            await asyncio.sleep(300)  # Always sleep, even after error
