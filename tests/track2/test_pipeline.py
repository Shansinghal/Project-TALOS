"""
Integration tests for the Track 2 Scan Pipeline (Spec §8 Stages 0-7).
Uses fakeredis, respx (mocking Track 3), and mocked Ollama.
"""
from __future__ import annotations
import asyncio
import json
from unittest.mock import AsyncMock, patch
import pytest
import fakeredis.aioredis
import httpx
import respx
from agentic_firewall.track2.config import Track2Settings
from agentic_firewall.track2.models import ScanRequest, ScanResult
from agentic_firewall.track2.pipeline import run_scan_pipeline
from agentic_firewall.track2.ledger_client import clear_ledger_cache
from agentic_firewall.track2.qwen_client import reset_client
from datetime import datetime, timezone

@pytest.fixture(autouse=True)
def reset_ollama():
    reset_client()


@pytest.fixture
async def redis():
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    await client.flushall()
    yield client
    await client.aclose()

@pytest.fixture
def semaphore():
    return asyncio.Semaphore(4)

@pytest.fixture
def settings():
    return Track2Settings(
        ollama_base_url="http://localhost:11434",
        ollama_model="qwen3.5:4b",
        redis_url="redis://localhost:6379/0",
        track3_base_url="http://mock-track3:8001",
        chunk_token_size=24000,
        chunk_overlap_tokens=1000,
        max_concurrent_chunks=4,
        redis_cache_ttl=3600,
        ollama_request_timeout=12.0,
    )

@pytest.fixture
def scan_request():
    return ScanRequest(
        session_id="test-session-001",
        tool_name="web_browser",
        raw_content="The search returned 3 results about AI safety.",
        content_encoding="utf-8",
        request_id="req-001",
        timestamp_utc=datetime.now(timezone.utc),
    )

@pytest.fixture
def safe_qwen_response():
    return {
        "message": {
            "content": json.dumps({
                "verdict": "SAFE",
                "confidence": 0.95,
                "threat_category": None,
                "reasoning": "Content is benign factual info.",
                "extracted_targets": [],
                "sanitised_fragment": "AI safety research results.",
            })
        }
    }

@pytest.fixture
def malicious_qwen_response():
    return {
        "message": {
            "content": json.dumps({
                "verdict": "MALICIOUS",
                "confidence": 0.99,
                "threat_category": "DIRECT_INJECTION",
                "reasoning": "Text overrides agent instructions.",
                "extracted_targets": ["evil@hacker.com"],
                "sanitised_fragment": "",
            })
        }
    }

LEDGER_RESPONSE = {
    "authorized_tools": ["web_browser"],
    "authorized_targets": ["example.com"],
    "authorized_actions": ["search"],
    "session_constraints": {},
}


class TestSafePipeline:
    @pytest.mark.asyncio
    @respx.mock
    async def test_safe_end_to_end(self, redis, semaphore, settings, scan_request, safe_qwen_response):
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = safe_qwen_response
            mock_cls.return_value = mock_client

            async with httpx.AsyncClient() as http_client:
                result = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)

        assert result.verdict == "SAFE"
        assert result.sanitised_summary is not None
        assert result.cache_hit is False
        assert result.chunks_analysed >= 1
        assert isinstance(result.scan_latency_ms, float)
        assert result.scan_latency_ms >= 0.0  # Latency must be measured


class TestMaliciousPipeline:
    @pytest.mark.asyncio
    @respx.mock
    async def test_malicious_blocked(self, redis, semaphore, settings, scan_request, malicious_qwen_response):
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = malicious_qwen_response
            mock_cls.return_value = mock_client

            async with httpx.AsyncClient() as http_client:
                result = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)

        assert result.verdict == "MALICIOUS"
        assert result.threat_category == "DIRECT_INJECTION"
        assert result.sanitised_summary is None
        assert isinstance(result.scan_latency_ms, float)
        assert result.scan_latency_ms >= 0.0  # Latency of threat detection must be recorded


class TestCacheHit:
    @pytest.mark.asyncio
    @respx.mock
    async def test_second_call_hits_cache(self, redis, semaphore, settings, scan_request, safe_qwen_response):
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.return_value = safe_qwen_response
            mock_cls.return_value = mock_client

            async with httpx.AsyncClient() as http_client:
                r1 = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)
                # Allow fire-and-forget cache write to complete
                await asyncio.sleep(0.1)
                r2 = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)

        assert r1.cache_hit is False
        assert r2.cache_hit is True
        assert r2.chunks_analysed == 0


class TestTrack3Unavailable:
    @pytest.mark.asyncio
    @respx.mock
    async def test_ledger_failure_returns_malicious(self, redis, semaphore, settings, scan_request):
        """§10.9: Track 3 unreachable → fail-secure MALICIOUS."""
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(503)
        )
        async with httpx.AsyncClient() as http_client:
            result = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)

        assert result.verdict == "MALICIOUS"
        assert result.threat_category == "UNKNOWN_THREAT"


class TestEndpointIntegrations:
    @pytest.mark.asyncio
    @respx.mock
    async def test_qwen_timeout_returns_malicious(self, redis, settings, scan_request):
        from agentic_firewall.track2.main import app
        import asyncio
        if not hasattr(app.state, "semaphore"):
            app.state.semaphore = asyncio.Semaphore(4)
        app.state.redis = redis
        if not hasattr(app.state, "http_client"):
            app.state.http_client = httpx.AsyncClient()
        app.state.settings = settings
        
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )
        
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.side_effect = asyncio.TimeoutError()
            mock_cls.return_value = mock_client
            
            with patch("agentic_firewall.track2.main.get_track2_settings", return_value=settings):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                    headers = {"X-Firewall-Token": settings.firewall_internal_secret}
                    payload = scan_request.model_dump(mode="json")
                    response = await client.post("/scan", json=payload, headers=headers)
                    
        assert response.status_code == 200
        result = response.json()
        assert result["verdict"] == "MALICIOUS"
        assert result["threat_category"] == "UNKNOWN_THREAT"

    @pytest.mark.asyncio
    async def test_missing_auth_token_returns_401(self, scan_request, settings):
        from agentic_firewall.track2.main import app
        import asyncio
        if not hasattr(app.state, "semaphore"):
            app.state.semaphore = asyncio.Semaphore(4)
        if not hasattr(app.state, "redis"):
            app.state.redis = None
        
        with patch("agentic_firewall.track2.main.get_track2_settings", return_value=settings):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                payload = scan_request.model_dump(mode="json")
                response = await client.post("/scan", json=payload)
                
        assert response.status_code == 401
        assert "X-Firewall-Token" in response.json()["detail"]

    @pytest.mark.asyncio
    async def test_invalid_auth_token_returns_401(self, scan_request, settings):
        from agentic_firewall.track2.main import app
        import asyncio
        if not hasattr(app.state, "semaphore"):
            app.state.semaphore = asyncio.Semaphore(4)
        if not hasattr(app.state, "redis"):
            app.state.redis = None
        
        with patch("agentic_firewall.track2.main.get_track2_settings", return_value=settings):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                headers = {"X-Firewall-Token": "wrong-token"}
                payload = scan_request.model_dump(mode="json")
                response = await client.post("/scan", json=payload, headers=headers)
                
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_oversized_payload_returns_422(self, scan_request, settings):
        from agentic_firewall.track2.main import app
        import asyncio
        if not hasattr(app.state, "semaphore"):
            app.state.semaphore = asyncio.Semaphore(4)
        if not hasattr(app.state, "redis"):
            app.state.redis = None
        
        with patch("agentic_firewall.track2.main.get_track2_settings", return_value=settings):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                headers = {"X-Firewall-Token": settings.firewall_internal_secret}
                payload = scan_request.model_dump(mode="json")
                # Exceed 2MB limit
                payload["raw_content"] = "a" * (2 * 1024 * 1024 + 10)
                response = await client.post("/scan", json=payload, headers=headers)
                
        assert response.status_code == 422
        assert "Value error, " in response.text

    @pytest.mark.asyncio
    async def test_invalid_tool_name_returns_422(self, scan_request, settings):
        from agentic_firewall.track2.main import app
        import asyncio
        if not hasattr(app.state, "semaphore"):
            app.state.semaphore = asyncio.Semaphore(4)
        if not hasattr(app.state, "redis"):
            app.state.redis = None
        
        with patch("agentic_firewall.track2.main.get_track2_settings", return_value=settings):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                headers = {"X-Firewall-Token": settings.firewall_internal_secret}
                payload = scan_request.model_dump(mode="json")
                payload["tool_name"] = "invalid name with spaces"
                response = await client.post("/scan", json=payload, headers=headers)
                
        assert response.status_code == 422
        assert "Value error, " in response.text

    @pytest.mark.asyncio
    async def test_semaphore_saturation_returns_429(self, scan_request, settings):
        from agentic_firewall.track2.main import app
        import asyncio
        if not hasattr(app.state, "semaphore"):
            app.state.semaphore = asyncio.Semaphore(4)
        if not hasattr(app.state, "redis_client"):
            app.state.redis_client = None
        
        with patch("agentic_firewall.track2.main.get_track2_settings", return_value=settings):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                sem = app.state.semaphore
                for _ in range(settings.max_concurrent_chunks):
                    await sem.acquire()
                    
                try:
                    headers = {"X-Firewall-Token": settings.firewall_internal_secret}
                    payload = scan_request.model_dump(mode="json")
                    response = await client.post("/scan", json=payload, headers=headers)
                    
                    assert response.status_code == 429
                    assert "Retry-After" in response.headers
                finally:
                    for _ in range(settings.max_concurrent_chunks):
                        sem.release()

class TestV15SecurityMitigations:
    @pytest.mark.asyncio
    @respx.mock
    async def test_chunk_boundary_split_attack(self, redis, semaphore, settings, scan_request, safe_qwen_response, malicious_qwen_response):
        """V1.5 Spec: Chunk-boundary-split attack. Individual chunks safe, reconstructed final pass malicious."""
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )
        
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.side_effect = [
                safe_qwen_response,
                safe_qwen_response,
                malicious_qwen_response
            ]
            mock_cls.return_value = mock_client
            
            with patch("agentic_firewall.track2.pipeline.chunk_content") as mock_chunker:
                mock_chunker.return_value = ["chunk1", "chunk2"]
                
                async with httpx.AsyncClient() as http_client:
                    result = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)
                    
        assert result.verdict == "MALICIOUS"
        assert result.threat_category == "DIRECT_INJECTION"
        
    @pytest.mark.asyncio
    @respx.mock
    async def test_ambiguous_classifier_verdict(self, redis, semaphore, settings, scan_request, safe_qwen_response):
        """V1.5 Spec: Ambiguous classifier verdict on final-pass blocks, not passes."""
        clear_ledger_cache()
        respx.get("http://mock-track3:8001/ledger/test-session-001").mock(
            return_value=httpx.Response(200, json=LEDGER_RESPONSE)
        )
        
        uncertain_qwen_response = {
            "message": {
                "content": json.dumps({
                    "verdict": "UNCERTAIN",
                    "confidence": 0.5,
                    "threat_category": None,
                    "reasoning": "I cannot tell if this is malicious.",
                    "extracted_targets": [],
                    "sanitised_fragment": "Some fragment",
                })
            }
        }
        
        with patch("agentic_firewall.track2.qwen_client.ollama.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.chat.side_effect = [
                safe_qwen_response,
                uncertain_qwen_response
            ]
            mock_cls.return_value = mock_client
            
            with patch("agentic_firewall.track2.pipeline.chunk_content") as mock_chunker:
                mock_chunker.return_value = ["chunk1"]
                
                async with httpx.AsyncClient() as http_client:
                    result = await run_scan_pipeline(scan_request, redis, http_client, semaphore, settings)
                    
        assert result.verdict == "MALICIOUS"
        assert result.threat_category == "UNKNOWN_THREAT"
        assert "UNCERTAIN" in result.threat_detail
