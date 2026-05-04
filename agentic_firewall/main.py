"""
Agentic Firewall — FastAPI Application Entry Point (Spec Section 13)

Async lifespan manager handles startup/shutdown of Redis pool,
httpx client, and LiteLLM callback registration. Exposes
``/chat/completions`` and ``/health`` endpoints.

Start with: uvicorn agentic_firewall.main:app --host 0.0.0.0 --port 4000
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict

import httpx
import litellm
import redis.asyncio as aioredis
import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from agentic_firewall.config import get_settings, Settings
from agentic_firewall.observability import (
    emit_firewall_event,
    setup_logging,
    setup_tracing,
)
from agentic_firewall.track1.models import FirewallEvent
from agentic_firewall.track1.router import AgenticFirewall, configure
from agentic_firewall.track2.client import semantic_scan
from agentic_firewall.track3.client import (
    build_capability_ledger,
    fast_path_regex_scan,
    get_capability_ledger,
)

logger = structlog.get_logger(__name__)


# ======================================================================
# Lifespan Manager (Spec §13)
# ======================================================================

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Application startup and shutdown lifecycle.

    STARTUP:
      1. Load config and init logging/tracing
      2. Initialize Redis connection pool (app.state.redis)
      3. Initialize httpx.AsyncClient with HTTP/2 (app.state.http_client)
      4. Create and register AgenticFirewall with litellm.callbacks
      5. Log startup summary

    SHUTDOWN:
      1. Close httpx client
      2. Close Redis pool
    """
    settings: Settings = get_settings()

    # --- Logging & Tracing ---
    setup_logging(settings)
    setup_tracing(settings)

    # --- Redis Connection Pool (§10.5, §10.9) ---
    redis_client = None
    try:
        redis_client = aioredis.from_url(
            settings.redis_url,
            max_connections=settings.redis_max_connections,
            decode_responses=True,
        )
        await redis_client.ping()
        await logger.ainfo(
            "redis_connected",
            url=settings.redis_url,
            max_connections=settings.redis_max_connections,
        )
    except Exception as exc:
        await logger.awarning(
            "redis_connection_failed",
            url=settings.redis_url,
            error=str(exc),
            detail="App will start in degraded mode",
        )
        redis_client = None

    app.state.redis = redis_client

    # --- httpx AsyncClient with HTTP/2 (§10.9, §11) ---
    # Timeout 15.0s exceeds TRACK2_SCAN_TIMEOUT_SECONDS=12.0
    # so asyncio.timeout() fires first for cleaner error handling
    http_client: httpx.AsyncClient = httpx.AsyncClient(
        http2=True,
        timeout=15.0,
    )
    app.state.http_client = http_client
    await logger.ainfo("httpx_client_initialized", http2=True, timeout=15.0)

    # --- Create emit_event closure capturing redis_client ---
    async def _emit(event: FirewallEvent) -> None:
        await emit_firewall_event(
            event,
            redis_client=redis_client,
            stream_name=settings.firewall_events_stream,
        )

    # --- Register AgenticFirewall with LiteLLM (§7) ---
    configure(
        redis_client=redis_client,
        http_client=http_client,
        settings=settings,
        track2_scan=semantic_scan,
        track3_build_ledger=build_capability_ledger,
        track3_get_ledger=get_capability_ledger,
        track3_regex_scan=fast_path_regex_scan,
        emit_event=_emit,
    )
    firewall_instance: AgenticFirewall = AgenticFirewall()
    litellm.callbacks = [firewall_instance]
    await logger.ainfo(
        "agentic_firewall_registered",
        callbacks=["AgenticFirewall"],
        upstream_model=settings.upstream_model,
    )

    # --- Startup complete ---
    await logger.ainfo(
        "application_startup_complete",
        port=4000,
        upstream_model=settings.upstream_model,
        track2_url=settings.track2_service_url,
        redis_status="connected" if redis_client else "disconnected",
    )

    yield  # ---- Application runs here ----

    # --- Shutdown ---
    await http_client.aclose()
    await logger.ainfo("httpx_client_closed")

    if redis_client is not None:
        await redis_client.aclose()
        await logger.ainfo("redis_pool_closed")


# ======================================================================
# FastAPI Application
# ======================================================================

app = FastAPI(
    title="Agentic Firewall — Track 1 Core Router",
    description="Zero-Trust API Gateway for autonomous AI agent traffic",
    version="1.0.0",
    lifespan=lifespan,
)


# ======================================================================
# Endpoints
# ======================================================================

@app.post("/chat/completions")
async def chat_completions(request: Request) -> JSONResponse:
    """
    Proxy endpoint for LLM chat completions.

    Accepts the same JSON payload format as the upstream LLM API.
    The AgenticFirewall callback intercepts inside ``litellm.acompletion()``
    to classify, scan, and sanitize the payload before forwarding.

    Args:
        request: The incoming FastAPI request with JSON body.

    Returns:
        JSONResponse containing the upstream LLM's response.
    """
    settings: Settings = get_settings()
    body: Dict[str, Any] = await request.json()

    # Inject headers into metadata for session ID extraction
    headers_dict: Dict[str, str] = dict(request.headers)
    if "metadata" not in body:
        body["metadata"] = {}
    body["metadata"]["headers"] = headers_dict

    messages = body.get("messages", [])
    model: str = body.get("model", settings.upstream_model)

    # litellm.acompletion triggers async_pre_call_hook inside AgenticFirewall
    response = await litellm.acompletion(
        model=model,
        messages=messages,
        api_base=settings.upstream_api_base,
        api_key=settings.litellm_master_key,
        metadata=body.get("metadata", {}),
    )

    return JSONResponse(content=response.model_dump())


@app.get("/health")
async def health_check(request: Request) -> JSONResponse:
    """
    Health check endpoint with machine-readable status.

    Returns service status including Redis connectivity and
    component registration state. Used by Track 4 to determine
    system health before running attack vectors.

    Response Schema:
        status: "healthy" | "degraded" | "unhealthy"
        redis: "connected" | "disconnected"
        track2_stub: bool
        track3_stub: bool
        litellm_callbacks_registered: bool
        timestamp: ISO8601

    "degraded" = app running with Redis unavailable (reduced security).
    """
    redis_client = getattr(request.app.state, "redis", None)
    redis_ok: bool = False

    if redis_client is not None:
        try:
            await redis_client.ping()
            redis_ok = True
        except Exception:
            redis_ok = False

    callbacks_registered: bool = (
        isinstance(litellm.callbacks, list)
        and any(isinstance(cb, AgenticFirewall) for cb in litellm.callbacks)
    )

    status: str
    if redis_ok and callbacks_registered:
        status = "healthy"
    elif callbacks_registered:
        status = "degraded"
    else:
        status = "unhealthy"

    return JSONResponse(
        content={
            "status": status,
            "redis": "connected" if redis_ok else "disconnected",
            "track2_stub": True,  # Will be False when Track 2 is integrated
            "track3_stub": True,  # Will be False when Track 3 is integrated
            "litellm_callbacks_registered": callbacks_registered,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
