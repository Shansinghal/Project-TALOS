"""
Agentic Firewall — Track 2 Ledger Client (Spec §8 Stage 2)

HTTP client for retrieving the Capability Ledger from Track 3.
Includes a local TTL-based LRU cache to reduce HTTP calls.

No stub mode. On any failure, raises LedgerFetchError which the
pipeline catches and converts to a fail-secure MALICIOUS verdict (§10.9).
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, Optional

import httpx
from pydantic import ValidationError

from agentic_firewall.track2.models import CapabilityLedger

logger = logging.getLogger(__name__)


class LedgerFetchError(Exception):
    """Raised when the Capability Ledger cannot be retrieved from Track 3."""

    def __init__(self, session_id: str, reason: str):
        self.session_id = session_id
        self.reason = reason
        super().__init__(f"Ledger fetch failed for {session_id}: {reason}")


# ---------------------------------------------------------------------------
# Local LRU Cache (TTL 30s)
# ---------------------------------------------------------------------------

class _LedgerCache:
    """
    Simple TTL-based cache for Capability Ledger responses.

    Stores only successful (200) responses. On Track 3 failure,
    evicts the stale entry rather than serving it (§10.9 compliance).
    """

    def __init__(self, ttl_seconds: float = 30.0, max_size: int = 128):
        self._ttl: float = ttl_seconds
        self._max_size: int = max_size
        self._store: Dict[str, tuple[CapabilityLedger, float]] = {}

    def get(self, session_id: str) -> Optional[CapabilityLedger]:
        entry = self._store.get(session_id)
        if entry is None:
            return None
        ledger, timestamp = entry
        if time.monotonic() - timestamp > self._ttl:
            # Expired — evict
            del self._store[session_id]
            return None
        return ledger

    def put(self, session_id: str, ledger: CapabilityLedger) -> None:
        # Passive cleanup: remove expired entries on write
        now = time.monotonic()
        expired = [k for k, (_, ts) in self._store.items() if now - ts > self._ttl]
        for k in expired:
            del self._store[k]
        # Evict oldest if at capacity
        if len(self._store) >= self._max_size and session_id not in self._store:
            oldest_key = min(self._store, key=lambda k: self._store[k][1])
            del self._store[oldest_key]
        self._store[session_id] = (ledger, now)

    def evict(self, session_id: str) -> None:
        """Evict a specific session on failure (never serve stale data)."""
        self._store.pop(session_id, None)


# Module-level cache instance
_cache: Optional[_LedgerCache] = None

def configure_ledger_cache(ttl_seconds: float = 30.0, max_size: int = 128) -> None:
    global _cache
    _cache = _LedgerCache(ttl_seconds=ttl_seconds, max_size=max_size)

def _get_cache() -> _LedgerCache:
    global _cache
    if _cache is None:
        _cache = _LedgerCache()
    return _cache


async def fetch_ledger(
    session_id: str,
    http_client: httpx.AsyncClient,
    track3_base_url: str = "http://localhost:8001",
) -> CapabilityLedger:
    """
    Stage 2 — Retrieve the Capability Ledger from Track 3.

    Checks the local LRU cache first. On cache miss, makes an HTTP GET
    to Track 3. On any failure, raises LedgerFetchError — the pipeline
    converts this to a fail-secure MALICIOUS verdict.

    Args:
        session_id: Session ID for ledger lookup.
        http_client: Shared httpx.AsyncClient from app state.
        track3_base_url: Track 3 service base URL.

    Returns:
        CapabilityLedger (frozen, read-only).

    Raises:
        LedgerFetchError: On non-200 response or connection failure.
    """
    # Check local cache first
    cached: Optional[CapabilityLedger] = _get_cache().get(session_id)
    if cached is not None:
        return cached

    # HTTP call to Track 3
    url: str = f"{track3_base_url}/ledger/{session_id}"
    try:
        response: httpx.Response = await http_client.get(url, timeout=5.0)
    except Exception as exc:
        _get_cache().evict(session_id)
        logger.critical(
            "track3_connection_failed",
            extra={
                "session_id": session_id,
                "url": url,
                "error": str(exc),
            },
        )
        raise LedgerFetchError(session_id, f"Connection failed: {exc}")

    if response.status_code != 200:
        _get_cache().evict(session_id)
        logger.critical(
            "track3_non_200",
            extra={
                "session_id": session_id,
                "status_code": response.status_code,
            },
        )
        raise LedgerFetchError(
            session_id,
            f"Track 3 returned HTTP {response.status_code}",
        )

    # Parse response
    try:
        data: Dict[str, Any] = response.json()
        ledger: CapabilityLedger = CapabilityLedger.model_validate(data)
    except (ValidationError, ValueError) as exc:
        _get_cache().evict(session_id)
        logger.critical(
            "track3_response_invalid",
            extra={
                "session_id": session_id,
                "error": str(exc),
            },
        )
        raise LedgerFetchError(session_id, f"Invalid response: {exc}")

    # Cache successful response
    _get_cache().put(session_id, ledger)
    return ledger


def clear_ledger_cache() -> None:
    """Clear the ledger cache (used in tests)."""
    _get_cache()._store.clear()
