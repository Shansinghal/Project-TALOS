"""
Track 3 — Redis Client Tests

Tests for the singleton pool, fail-secure wrappers, and pipeline operations.
Uses fakeredis for all tests — no live Redis required.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
import fakeredis.aioredis

from agentic_firewall.track3 import redis_client as rc
from agentic_firewall.track3.exceptions import RedisUnavailableError


@pytest_asyncio.fixture(autouse=True)
async def setup_fakeredis():
    """Initialize and teardown fakeredis for each test."""
    fake = fakeredis.aioredis.FakeRedis(decode_responses=True)
    await rc.init_pool(fake)
    yield fake
    await rc.close_pool()


# -----------------------------------------------------------------------
# Health Check
# -----------------------------------------------------------------------

class TestHealthCheck:
    @pytest.mark.asyncio
    async def test_health_check_true_with_fakeredis(self):
        result = await rc.health_check()
        assert result is True

    @pytest.mark.asyncio
    async def test_health_check_false_when_not_initialized(self):
        await rc.close_pool()
        result = await rc.health_check()
        assert result is False


# -----------------------------------------------------------------------
# get_client
# -----------------------------------------------------------------------

class TestGetClient:
    @pytest.mark.asyncio
    async def test_returns_initialized_client(self):
        client = rc.get_client()
        assert client is not None

    @pytest.mark.asyncio
    async def test_raises_if_not_initialized(self):
        await rc.close_pool()
        with pytest.raises(RedisUnavailableError):
            rc.get_client()

    @pytest.mark.asyncio
    async def test_same_client_reused(self):
        c1 = rc.get_client()
        c2 = rc.get_client()
        assert c1 is c2


# -----------------------------------------------------------------------
# safe_get / safe_set
# -----------------------------------------------------------------------

class TestSafeOps:
    @pytest.mark.asyncio
    async def test_safe_get_returns_none_on_miss(self):
        result = await rc.safe_get("nonexistent:key")
        assert result is None

    @pytest.mark.asyncio
    async def test_safe_set_and_get(self):
        success = await rc.safe_set("test:key", "hello", ttl=60)
        assert success is True
        value = await rc.safe_get("test:key")
        assert value == "hello"

    @pytest.mark.asyncio
    async def test_safe_set_fails_secure_on_closed_pool(self):
        await rc.close_pool()
        result = await rc.safe_set("test:key", "val", ttl=60)
        assert result is False

    @pytest.mark.asyncio
    async def test_decode_responses_returns_str(self, setup_fakeredis):
        await rc.safe_set("str:test", "value", ttl=60)
        result = await rc.safe_get("str:test")
        assert isinstance(result, str)


# -----------------------------------------------------------------------
# safe_nx_set
# -----------------------------------------------------------------------

class TestSafeNxSet:
    @pytest.mark.asyncio
    async def test_nx_set_succeeds_on_new_key(self):
        result = await rc.safe_nx_set("nx:key", "value", ttl=60)
        assert result is True

    @pytest.mark.asyncio
    async def test_nx_set_returns_false_on_collision(self):
        await rc.safe_nx_set("nx:key", "first", ttl=60)
        result = await rc.safe_nx_set("nx:key", "second", ttl=60)
        assert result is False
        # Original value preserved
        value = await rc.safe_get("nx:key")
        assert value == "first"


# -----------------------------------------------------------------------
# safe_delete / safe_expire
# -----------------------------------------------------------------------

class TestSafeDeleteExpire:
    @pytest.mark.asyncio
    async def test_safe_delete(self):
        await rc.safe_set("del:key", "val", ttl=60)
        count = await rc.safe_delete("del:key")
        assert count == 1
        assert await rc.safe_get("del:key") is None

    @pytest.mark.asyncio
    async def test_safe_expire(self):
        await rc.safe_set("exp:key", "val", ttl=60)
        result = await rc.safe_expire("exp:key", 120)
        assert result is True


# -----------------------------------------------------------------------
# Pipeline
# -----------------------------------------------------------------------

class TestPipeline:
    @pytest.mark.asyncio
    async def test_pipeline_commits_atomically(self):
        async with rc.pipeline() as pipe:
            pipe.set("p:key1", "val1")
            pipe.set("p:key2", "val2")

        v1 = await rc.safe_get("p:key1")
        v2 = await rc.safe_get("p:key2")
        assert v1 == "val1"
        assert v2 == "val2"
