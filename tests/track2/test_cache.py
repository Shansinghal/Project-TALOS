"""
Unit tests for the Track 2 Redis Cache (Spec §8 Stages 1 & 7).
Uses fakeredis for in-memory Redis simulation.
"""
from __future__ import annotations
import pytest
import fakeredis.aioredis
from agentic_firewall.track2.cache import cache_get, cache_set, _build_cache_key
from agentic_firewall.track2.models import ScanResult


@pytest.fixture
async def redis():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield client
    await client.aclose()


def _safe() -> ScanResult:
    return ScanResult(request_id="r1", verdict="SAFE", confidence=0.9,
                      sanitised_summary="Clean.", chunks_analysed=1, scan_latency_ms=100.0)

def _mal() -> ScanResult:
    return ScanResult(request_id="r2", verdict="MALICIOUS", confidence=0.99,
                      threat_category="DIRECT_INJECTION", chunks_analysed=1, scan_latency_ms=50.0)


class TestCacheKey:
    def test_per_session_isolation(self):
        assert _build_cache_key("A", "h") != _build_cache_key("B", "h")

    def test_format(self):
        assert _build_cache_key("s1", "h1") == "track2:scan:s1:h1"


class TestCacheOps:
    @pytest.mark.asyncio
    async def test_miss(self, redis):
        assert await cache_get("s", "x", redis) is None

    @pytest.mark.asyncio
    async def test_hit(self, redis):
        await cache_set("s", "h", _safe(), redis, 3600)
        r = await cache_get("s", "h", redis)
        assert r is not None and r.verdict == "SAFE"

    @pytest.mark.asyncio
    async def test_malicious_not_cached(self, redis):
        await cache_set("s", "h2", _mal(), redis, 3600)
        assert not await redis.exists(_build_cache_key("s", "h2"))

    @pytest.mark.asyncio
    async def test_ttl(self, redis):
        await cache_set("s", "h3", _safe(), redis, 60)
        assert 0 < await redis.ttl(_build_cache_key("s", "h3")) <= 60

    @pytest.mark.asyncio
    async def test_none_redis(self):
        await cache_set("s", "h", _safe(), None, 60)
        assert await cache_get("s", "h", None) is None
