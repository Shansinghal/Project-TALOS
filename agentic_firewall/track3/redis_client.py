"""
Agentic Firewall — Track 3 Async Redis Client (Spec §3.2)

Module-level singleton pool with fail-secure wrappers.
All operations catch RedisError and return safe defaults.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Optional

import redis.asyncio as aioredis

from agentic_firewall.track3.exceptions import RedisUnavailableError

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------
_pool: Optional[aioredis.Redis] = None


async def init_pool(redis_url: str, max_connections: int = 20) -> None:
    """
    Initialize the Redis connection pool singleton.

    Called once during lifespan startup. Can also accept an existing
    client (e.g. fakeredis) for testing.
    """
    global _pool
    if isinstance(redis_url, aioredis.Redis):
        # Accept a pre-built client (for testing with fakeredis)
        _pool = redis_url
        return

    _pool = aioredis.from_url(
        redis_url,
        max_connections=max_connections,
        socket_timeout=5.0,
        socket_connect_timeout=3.0,
        decode_responses=True,
        health_check_interval=30,
    )


async def close_pool() -> None:
    """Close the Redis pool. Called during lifespan shutdown."""
    global _pool
    if _pool is not None:
        await _pool.aclose()
        _pool = None


def get_client() -> aioredis.Redis:
    """
    Return the initialized Redis client.

    Raises RedisUnavailableError if init_pool() has not been called.
    """
    if _pool is None:
        raise RedisUnavailableError("Redis pool not initialized — call init_pool() first")
    return _pool


async def health_check() -> bool:
    """
    PING Redis. Returns False on error (never raises).

    Used for startup validation and /health endpoint.
    """
    if _pool is None:
        return False
    try:
        await _pool.ping()
        return True
    except Exception as exc:
        logger.error("redis_health_check_failed", extra={"error": str(exc)})
        return False


# ---------------------------------------------------------------------------
# Fail-secure wrappers
# ---------------------------------------------------------------------------

async def safe_get(key: str) -> Optional[str]:
    """GET key. Returns None on miss or error (fail-secure)."""
    try:
        client = get_client()
        return await client.get(key)
    except RedisUnavailableError:
        return None
    except aioredis.RedisError as exc:
        logger.error("redis_safe_get_failed", extra={"key": key, "error": str(exc)})
        return None


async def safe_set(key: str, value: str, ttl: int) -> bool:
    """SET key with TTL. Returns False on error."""
    try:
        client = get_client()
        await client.setex(key, ttl, value)
        return True
    except RedisUnavailableError:
        return False
    except aioredis.RedisError as exc:
        logger.error("redis_safe_set_failed", extra={"key": key, "error": str(exc)})
        return False


async def safe_nx_set(key: str, value: str, ttl: int) -> bool:
    """
    SET NX + EXPIRE atomically via pipeline.

    Returns True if key was set (new), False if key already existed (collision).
    Returns False on any Redis error.
    """
    try:
        client = get_client()
        pipe = client.pipeline(transaction=True)
        pipe.set(key, value, nx=True)
        pipe.expire(key, ttl)
        results = await pipe.execute()
        # results[0] is True if SET NX succeeded, None/False if key existed
        return bool(results[0])
    except RedisUnavailableError:
        return False
    except aioredis.RedisError as exc:
        logger.error("redis_safe_nx_set_failed", extra={"key": key, "error": str(exc)})
        return False


async def safe_delete(*keys: str) -> int:
    """DEL keys. Returns count of deleted keys, 0 on error."""
    try:
        client = get_client()
        return await client.delete(*keys)
    except (RedisUnavailableError, aioredis.RedisError) as exc:
        logger.error("redis_safe_delete_failed", extra={"keys": keys, "error": str(exc)})
        return 0


async def safe_expire(key: str, ttl: int) -> bool:
    """EXPIRE key. Returns False on error."""
    try:
        client = get_client()
        return await client.expire(key, ttl)
    except (RedisUnavailableError, aioredis.RedisError) as exc:
        logger.error("redis_safe_expire_failed", extra={"key": key, "error": str(exc)})
        return False


# ---------------------------------------------------------------------------
# Pipeline context manager
# ---------------------------------------------------------------------------

@asynccontextmanager
async def pipeline() -> AsyncGenerator[Any, None]:
    """
    Async context manager for atomic multi-key Redis operations.

    Usage:
        async with pipeline() as pipe:
            pipe.set(key1, val1)
            pipe.set(key2, val2)
        # execute() is called automatically on exit
    """
    client = get_client()
    pipe = client.pipeline(transaction=True)
    try:
        yield pipe
        await pipe.execute()
    except aioredis.RedisError as exc:
        logger.error("redis_pipeline_failed", extra={"error": str(exc)})
        raise RedisUnavailableError(
            f"Pipeline execution failed: {exc}", detail={"error": str(exc)}
        ) from exc
