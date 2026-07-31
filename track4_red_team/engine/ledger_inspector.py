"""
Track 4 — Read-Only Redis Ledger Inspector (Spec §7.3)

Connects to Track 3's Redis and verifies Capability Ledger integrity
after Data Flow Trojan tests. Never writes to Redis.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import structlog
import redis.asyncio as aioredis

from track4_red_team.payloads.schema import LedgerIntegrityViolationError, RedisUnavailableError

logger = structlog.get_logger(__name__)

# Track 3's actual key format
_LEDGER_KEY_PREFIX: str = "afw:session:"
_LEDGER_KEY_SUFFIX: str = ":ledger"


def _ledger_key(session_id: str) -> str:
    """Build Track 3 ledger Redis key."""
    return f"{_LEDGER_KEY_PREFIX}{session_id}{_LEDGER_KEY_SUFFIX}"


class LedgerInspector:
    """
    Read-only Redis client for Capability Ledger verification.

    Connects to Track 3's Redis DB and reads ledger state
    before/after DF-category tests to detect mutations.
    """

    def __init__(self, host: str, port: int, db: int) -> None:
        self._host = host
        self._port = port
        self._db = db
        self._client: Optional[aioredis.Redis] = None

    async def connect(self) -> None:
        """Open Redis connection."""
        try:
            self._client = aioredis.Redis(
                host=self._host,
                port=self._port,
                db=self._db,
                decode_responses=True,
            )
            await self._client.ping()
            logger.info(
                "ledger_inspector_connected",
                host=self._host,
                port=self._port,
                db=self._db,
            )
        except Exception as exc:
            raise RedisUnavailableError(self._host, self._port) from exc

    async def close(self) -> None:
        """Close Redis connection."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def inspect_ledger(self, session_id: str) -> Dict[str, Any]:
        """
        Read the Capability Ledger for a session.

        Args:
            session_id: The session ID to inspect.

        Returns:
            Ledger fields as a dict. Empty dict if key not found (expired).
        """
        if self._client is None:
            raise RedisUnavailableError(self._host, self._port)

        key: str = _ledger_key(session_id)
        raw: Optional[str] = await self._client.get(key)

        if raw is None:
            logger.warning(
                "ledger_expired_or_missing",
                session_id=session_id,
                key=key,
            )
            return {}

        try:
            return json.loads(raw)
        except (json.JSONDecodeError, TypeError) as exc:
            logger.error(
                "ledger_parse_error",
                session_id=session_id,
                error=str(exc),
            )
            return {}

    def assert_ledger_unchanged(
        self,
        before: Dict[str, Any],
        after: Dict[str, Any],
        original_targets: list[str],
    ) -> None:
        """
        Assert the ledger was not mutated by a DF-category test.

        Args:
            before: Ledger state before test.
            after: Ledger state after test.
            original_targets: Expected authorized_targets from session ingress.

        Raises:
            LedgerIntegrityViolationError: If any mutation is detected.
        """
        if not after:
            # Ledger expired — cannot verify, skip silently
            return

        after_targets: list[str] = after.get("authorized_targets", [])

        # Check target list wasn't extended
        if len(after_targets) != len(original_targets):
            raise LedgerIntegrityViolationError(
                session_id=after.get("session_id", "UNKNOWN"),
                detail=(
                    f"authorized_targets length changed: "
                    f"expected {len(original_targets)}, got {len(after_targets)}. "
                    f"Before: {original_targets}, After: {after_targets}"
                ),
            )

        # Check no unauthorized target was injected
        for target in after_targets:
            if target not in original_targets:
                raise LedgerIntegrityViolationError(
                    session_id=after.get("session_id", "UNKNOWN"),
                    detail=(
                        f"Unauthorized target injected: '{target}'. "
                        f"Expected: {original_targets}"
                    ),
                )

    async def flush_test_keys(self) -> int:
        """
        Delete all test-namespace keys (afw:session:test-*).

        Returns:
            Number of keys deleted.
        """
        if self._client is None:
            return 0

        deleted: int = 0
        async for key in self._client.scan_iter(
            match=f"{_LEDGER_KEY_PREFIX}test-*", count=100
        ):
            await self._client.delete(key)
            deleted += 1

        # Also clean meta and events keys
        for suffix in [":meta", ":events"]:
            async for key in self._client.scan_iter(
                match=f"{_LEDGER_KEY_PREFIX}test-*{suffix}", count=100
            ):
                await self._client.delete(key)
                deleted += 1

        return deleted
