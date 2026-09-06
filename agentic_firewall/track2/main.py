"""
Agentic Firewall — Track 2 FastAPI Application (Spec §14)

Standalone microservice on port 8002.
Start with: uvicorn agentic_firewall.track2.main:app --port 8002
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import sys
from contextlib import asynccontextmanager
from typing import AsyncGenerator

import httpx
import ollama
import redis.asyncio as aioredis
import structlog
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from prometheus_client import make_asgi_app

from agentic_firewall.track2.config import Track2Settings, get_track2_settings
from agentic_firewall.track2.ledger_client import configure_ledger_cache
from agentic_firewall.track2.models import HealthResponse, ScanRequest, ScanResult
from agentic_firewall.track2.pipeline import run_scan_pipeline
from agentic_firewall.track2.tracing import setup_tracing

logger = structlog.get_logger(__name__)


# ======================================================================
# Lifespan Manager (§14)
# ======================================================================

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup and shutdown lifecycle."""
    settings: Track2Settings = get_track2_settings()

    print(f"=== Track 2 Settings ===")
    print(f"OLLAMA_BASE_URL: {settings.ollama_base_url}")
    print(f"OLLAMA_MODEL: {settings.ollama_model}")
    print(f"TRACK2_SERVICE_PORT: {settings.track2_service_port}")
    print(f"TRACK3_BASE_URL: {settings.track3_base_url}")


    # --- Logging ---
    _setup_logging(settings.log_level)

    # --- Redis (degraded mode if unreachable) ---
    redis_client = aioredis.from_url(
        settings.redis_url,
        max_connections=settings.redis_max_connections,
        decode_responses=True,
        socket_timeout=3.0,
        socket_connect_timeout=3.0,
    )
    try:
        await redis_client.ping()
        await logger.ainfo("redis_connected", url=settings.redis_url)
    except Exception as exc:
        await logger.awarning(
            "redis_unavailable_degraded_mode",
            url=settings.redis_url,
            error=str(exc),
            detail="Track 2 will start without cache. All scans will go to Ollama.",
        )
        redis_client = None  # type: ignore[assignment]

    app.state.redis = redis_client

    # --- Ollama Health Check (abort if unreachable) ---
    ollama_ok: bool = False
    model_loaded: bool = False
    try:
        async with httpx.AsyncClient(timeout=10.0) as check_client:
            resp = await check_client.get(f"{settings.ollama_base_url}/api/tags")
            if resp.status_code == 200:
                ollama_ok = True
                models_data = resp.json()
                model_names = [
                    m.get("name", "") for m in models_data.get("models", [])
                ]
                model_loaded = any(
                    settings.ollama_model in name for name in model_names
                )
                await logger.ainfo(
                    "ollama_connected",
                    base_url=settings.ollama_base_url,
                    model_loaded=model_loaded,
                    available_models=model_names[:5],
                )
    except Exception as exc:
        await logger.acritical(
            "ollama_unreachable_aborting",
            base_url=settings.ollama_base_url,
            error=str(exc),
        )
        raise SystemExit(1)

    if not ollama_ok:
        await logger.acritical("ollama_health_check_failed")
        raise SystemExit(1)

    # --- Warm-up inference ---
    try:
        warm_client = ollama.AsyncClient(host=settings.ollama_base_url)
        await warm_client.chat(
            model=settings.ollama_model,
            messages=[{"role": "user", "content": "ping"}],
            format="json",
            options={"temperature": 0.0, "num_predict": 8},
        )
        await logger.ainfo(
            "ollama_warmup_complete", model=settings.ollama_model
        )
    except Exception as exc:
        await logger.awarning(
            "ollama_warmup_failed",
            model=settings.ollama_model,
            error=str(exc),
        )

    # --- httpx client for Track 3 calls ---
    http_client = httpx.AsyncClient(http2=True, timeout=10.0)
    app.state.http_client = http_client

    # --- Ledger Cache Wiring ---
    configure_ledger_cache(
        ttl_seconds=settings.ledger_lru_cache_ttl,
        max_size=settings.ledger_lru_cache_size,
    )

    # --- Global Semaphore (singleton, §10.12) ---
    app.state.semaphore = asyncio.Semaphore(settings.max_concurrent_chunks)
    app.state.settings = settings

    # --- Tracing ---
    setup_tracing(settings.otel_endpoint)

    # --- Ready ---
    await logger.ainfo(
        "track2_ready",
        model=settings.ollama_model,
        port=settings.track2_service_port,
    )

    yield  # ---- Application runs ----

    # --- Shutdown ---
    await http_client.aclose()
    if redis_client is not None:
        await redis_client.aclose()
    await logger.ainfo("track2_shutdown_complete")



# ======================================================================
# FastAPI App
# ======================================================================

app = FastAPI(
    title="Agentic Firewall — Track 2 Semantic Bouncer",
    description="Quarantined LLM microservice for prompt injection detection",
    version="1.0.0",
    lifespan=lifespan,
)

# Mount Prometheus /metrics
_metrics_app = make_asgi_app()
app.mount("/metrics", _metrics_app)


# ======================================================================
# Authentication Dependency
# ======================================================================

async def _verify_firewall_token(
    x_firewall_token: str = Header(None),
) -> None:
    """
    Validate X-Firewall-Token header (§15.6).

    Checked BEFORE Pydantic validation to prevent unauthenticated
    payload parsing.
    """
    settings = get_track2_settings()
    if not x_firewall_token or not hmac.compare_digest(
        x_firewall_token, settings.firewall_internal_secret
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Firewall-Token")


# ======================================================================
# Semaphore Dependency
# ======================================================================

async def _acquire_semaphore(request: Request) -> asyncio.Semaphore:
    """
    Check the global semaphore availability (§10.12).

    Returns 429 with Retry-After when all slots are in use.
    Actual slot acquisition happens inside analyse_chunk().
    """
    sem: asyncio.Semaphore = request.app.state.semaphore
    
    if sem.locked():
        raise HTTPException(
            status_code=429,
            detail="Scan capacity saturated — retry later",
            headers={"Retry-After": "5"},
        )
            
    return sem


# ======================================================================
# Endpoints
# ======================================================================

@app.post("/scan", dependencies=[Depends(_verify_firewall_token)])
async def scan_endpoint(
    scan_request: ScanRequest,
    request: Request,
    semaphore: asyncio.Semaphore = Depends(_acquire_semaphore),
) -> ScanResult:
    """
    POST /scan — Full scan pipeline entry point.

    Called by Track 1 with X-Firewall-Token authentication.
    """
    redis_client = request.app.state.redis
    http_client = request.app.state.http_client
    settings = request.app.state.settings

    result: ScanResult = await run_scan_pipeline(
        request=scan_request,
        redis_client=redis_client,
        http_client=http_client,
        semaphore=semaphore,
        settings=settings,
    )

    return result


@app.get("/health")
async def health_check(request: Request) -> HealthResponse:
    """
    GET /health — Liveness/readiness probe (§7).

    Returns 503 if Ollama or Redis is unreachable.
    """
    settings = get_track2_settings()

    # Redis check
    redis_ok = False
    redis_client = getattr(request.app.state, "redis", None)
    if redis_client:
        try:
            await redis_client.ping()
            redis_ok = True
        except Exception:
            pass

    # Ollama check
    ollama_ok = False
    model_loaded = False
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{settings.ollama_base_url}/api/tags")
            if resp.status_code == 200:
                ollama_ok = True
                models = resp.json().get("models", [])
                model_loaded = any(
                    settings.ollama_model in m.get("name", "")
                    for m in models
                )
    except Exception:
        pass

    if not (ollama_ok and model_loaded):
        status = "unhealthy"
    elif not redis_ok:
        status = "degraded"
    else:
        status = "healthy"

    response = HealthResponse(
        status=status,
        ollama_reachable=ollama_ok,
        redis_reachable=redis_ok,
        model_loaded=model_loaded,
    )

    if status == "unhealthy":
        return JSONResponse(content=response.model_dump(), status_code=503)

    return response


@app.get("/version")
async def version_info() -> dict:
    """Return service version metadata."""
    return {"service": "track2-semantic-bouncer", "version": "1.0.0"}


# ======================================================================
# Helpers
# ======================================================================

def _setup_logging(log_level: str) -> None:
    """Configure structlog for Track 2."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )
    logging.basicConfig(format="%(message)s", stream=sys.stderr, level=level)
