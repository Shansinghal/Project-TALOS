"""
Agentic Firewall — Track 3 Capability Ledger (Spec §3.2, §6)

Build, read, and protect the immutable per-session ledger.
Uses SET NX for collision detection (FIX-03). Retries on RedisError.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from pydantic import ValidationError

from agentic_firewall.shared.constants import (
    TRACK3_SESSION_PREFIX,
    TRACK3_LEDGER_SUFFIX,
    TRACK3_EVENTS_SUFFIX,
    SecurityEventType,
)
from agentic_firewall.track3.config import get_track3_settings
from agentic_firewall.track3.exceptions import (
    ExtractionTimeoutError,
    ExtractionValidationError,
    RedisUnavailableError,
)
from agentic_firewall.track3.extraction import extract_ledger_fields
from agentic_firewall.track3.redis_client import safe_get, safe_nx_set, get_client
from agentic_firewall.track3.schemas import (
    CapabilityLedger,
    LedgerExtractionOutput,
    SecurityEvent,
)

logger = logging.getLogger(__name__)


def _ledger_key(session_id: str) -> str:
    """Build Redis key for a session's ledger."""
    return f"{TRACK3_SESSION_PREFIX}{session_id}{TRACK3_LEDGER_SUFFIX}"


async def build_ledger(
    session_id: str,
    raw_prompt_text: str,
) -> CapabilityLedger:
    """
    Extract ledger fields from raw prompt and write to Redis atomically.

    Uses SET NX — if key already exists, returns existing ledger (idempotent).
    Retries on RedisError with exponential backoff (3 attempts, FIX-03).

    Args:
        session_id: Generated UUID4 session identifier.
        raw_prompt_text: First user message text.

    Returns:
        Frozen CapabilityLedger.

    Raises:
        ExtractionTimeoutError: Ollama timed out.
        ExtractionValidationError: Ollama returned invalid data.
        RedisUnavailableError: Redis failed after 3 retries.
    """
    settings = get_track3_settings()

    # Step 1: Extract structured fields from Ollama
    output: LedgerExtractionOutput = await extract_ledger_fields(
        raw_prompt_text, session_id
    )

    # Step 2: Build frozen ledger model
    now = datetime.now(timezone.utc)
    ledger = CapabilityLedger(
        session_id=session_id,
        authorized_tools=output.authorized_tools,
        authorized_targets=output.authorized_targets,
        authorized_domains=output.authorized_domains,
        authorized_actions=output.authorized_actions,
        session_constraints=output.session_constraints,
        task_objective=output.task_objective,
        session_created_at=now,
        ttl_seconds=settings.afw_session_ttl,
    )

    # Step 3: Write to Redis with SET NX + retry (FIX-03)
    key = _ledger_key(session_id)
    ledger_json = ledger.model_dump_json()

    delays = [0.1, 0.3, 0.9]
    for attempt, delay in enumerate(delays):
        success = await safe_nx_set(key, ledger_json, ttl=settings.afw_session_ttl)

        if success:
            return ledger

        # SET NX returned False — key already exists (collision or race)
        logger.warning(
            "ledger_double_write",
            extra={"session_id": session_id, "attempt": attempt},
        )
        existing = await get_ledger(session_id)
        if existing is not None:
            return existing  # Idempotent — return existing ledger

        # Key exists but we can't read it — Redis inconsistency
        if attempt < len(delays) - 1:
            await asyncio.sleep(delay)

    raise RedisUnavailableError(
        f"Ledger write failed after 3 retries for session {session_id}",
        session_id=session_id,
    )


async def get_ledger(session_id: str) -> Optional[CapabilityLedger]:
    """
    Read ledger from Redis and deserialize.

    Returns None on miss or corrupt data (fail-secure).
    """
    key = _ledger_key(session_id)
    raw = await safe_get(key)
    if raw is None:
        return None

    try:
        return CapabilityLedger.model_validate_json(raw)
    except (ValidationError, Exception) as exc:
        logger.error(
            "ledger_deserialization_failed",
            extra={"session_id": session_id, "error": str(exc)},
        )
        return None  # Fail secure — treat corrupt ledger as absent


async def attempt_ledger_write(
    session_id: str,
    incoming_data: Dict[str, Any],
) -> bool:
    """
    Handle attempted ledger modification.

    ALWAYS returns False. NEVER modifies Redis. Logs LEDGER_TAMPER_ATTEMPT.
    Called when a tool response tries to inject new authorized targets.
    """
    from agentic_firewall.track3.session import log_security_event

    event = SecurityEvent(
        event_type=SecurityEventType.LEDGER_TAMPER_ATTEMPT,
        session_id=session_id,
        timestamp=datetime.now(timezone.utc),
        details={
            "attempted_data_keys": list(incoming_data.keys()),
            "snippet": str(incoming_data)[:120],
        },
    )
    await log_security_event(session_id, event)
    logger.warning(
        "LEDGER_TAMPER_ATTEMPT",
        extra={"session_id": session_id, "keys": list(incoming_data.keys())},
    )
    return False


async def get_authorized_params(session_id: str) -> Optional[Dict[str, Any]]:
    """
    Return authorized parameters dict for Track 2 cross-reference.

    Returns None on ledger miss — caller must treat None as maximum restriction.
    """
    ledger = await get_ledger(session_id)
    if ledger is None:
        return None

    return {
        "authorized_tools": ledger.authorized_tools,
        "authorized_targets": ledger.authorized_targets,
        "authorized_domains": ledger.authorized_domains,
        "authorized_actions": ledger.authorized_actions,
    }
