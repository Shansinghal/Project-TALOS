"""
Agentic Firewall — FastAPI Application Entry Point (Spec Section 13)

Async lifespan manager handles startup/shutdown of Redis pool,
httpx client, Track 3 initialization, and LiteLLM callback registration.
Exposes ``/chat/completions``, ``/health``, and ``/ledger/{session_id}``.

Start with: uvicorn agentic_firewall.main:app --host 0.0.0.0 --port 4000
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict

import httpx
import litellm
import redis.asyncio as aioredis
import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from agentic_firewall.config import get_settings, Settings
from agentic_firewall.shared.observability import (
    emit_firewall_event,
    setup_logging,
    setup_tracing,
)
from agentic_firewall.track1.models import FirewallEvent
from agentic_firewall.track1.exceptions import StateServiceUnavailableException
from agentic_firewall.track1.router import AgenticFirewall, configure
from agentic_firewall.track2.client import (
    configure as track2_configure,
    semantic_scan,
)
from agentic_firewall.track3.client import (
    build_capability_ledger,
    fast_path_regex_scan,
    get_capability_ledger,
)
from agentic_firewall.track3.config import get_track3_settings
from agentic_firewall.track3.extraction import (
    init_http_client as track3_init_http,
    close_http_client as track3_close_http,
    init_semaphore as track3_init_semaphore,
)
from agentic_firewall.track3.exceptions import ExtractionValidationError, ExtractionTimeoutError
from agentic_firewall.track3.heuristics import load_patterns, get_total_pattern_count
from agentic_firewall.track3.ledger import get_ledger, get_authorized_params
from agentic_firewall.track3.redis_client import (
    init_pool as track3_init_pool,
    close_pool as track3_close_pool,
    health_check as track3_health_check,
)
from agentic_firewall.track3.session import cleanup_orphans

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
      2. Initialize Redis connection pool (shared by Track 1 + Track 3)
      3. Initialize Track 3 (httpx client, semaphore, patterns)
      4. Initialize httpx.AsyncClient with HTTP/2 for Track 2
      5. Create and register AgenticFirewall with litellm.callbacks
      6. Spawn background orphan cleanup task
      7. Log startup summary

    SHUTDOWN:
      1. Cancel background tasks
      2. Close httpx clients
      3. Close Redis pools
    """
    settings: Settings = get_settings()
    track3_settings = get_track3_settings()

    print(f"=== Track 1 Settings ===")
    print(f"UPSTREAM_MODEL: {settings.upstream_model}")
    print(f"UPSTREAM_API_BASE: {settings.upstream_api_base}")
    
    print(f"=== Track 3 Settings ===")
    print(f"REDIS_URL: {track3_settings.redis_url}")
    print(f"REDIS_MAX_CONNECTIONS: {track3_settings.redis_max_connections}")
    # Note: REDIS_CACHE_TTL might not be in track3_settings explicitly, falling back to what's available
    print(f"OLLAMA_EXTRACTION_MODEL: {track3_settings.ollama_extraction_model}")

    # --- Logging & Tracing ---
    setup_logging(settings)
    setup_tracing(settings)

    # --- Redis Connection Pool (shared by Track 1 + Track 3) ---
    redis_client = None
    try:
        redis_client = aioredis.from_url(
            settings.redis_url,
            max_connections=settings.redis_max_connections,
            decode_responses=True,
            socket_timeout=5.0,
            socket_connect_timeout=3.0,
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
            detail="App will fall back to fakeredis",
        )
        try:
            import fakeredis.aioredis
            redis_client = fakeredis.aioredis.FakeRedis(decode_responses=True)
            await logger.ainfo("fakeredis_fallback_enabled")
        except ImportError:
            redis_client = None

    app.state.redis = redis_client

    # --- Track 3 Initialization ---
    # Init Track 3 Redis pool (reuse Track 1's connection)
    if redis_client is not None:
        await track3_init_pool(redis_client)
    else:
        await logger.awarning("track3_redis_unavailable")

    # Init Track 3 Ollama HTTP client (FIX-11)
    await track3_init_http(track3_settings.ollama_base_url)

    # Init extraction semaphore inside event loop (FIX-07)
    track3_init_semaphore(track3_settings.afw_max_concurrent_extractions)

    # Load heuristic patterns from YAML
    try:
        load_patterns(track3_settings.afw_pattern_file_path)
        await logger.ainfo(
            "track3_patterns_loaded",
            count=get_total_pattern_count(),
            path=str(track3_settings.afw_pattern_file_path),
        )
    except Exception as exc:
        await logger.acritical(
            "track3_pattern_load_failed",
            error=str(exc),
        )

    # Load ML classifier (ONNX Runtime DeBERTa)
    if track3_settings.afw_ml_enabled:
        try:
            from agentic_firewall.track3.ml_classifier import load_model, is_loaded
            load_model(
                track3_settings.afw_ml_model_dir,
                max_length=track3_settings.afw_ml_max_length,
            )
            await logger.ainfo(
                "track3_ml_classifier_loaded",
                model_dir=str(track3_settings.afw_ml_model_dir),
                ml_loaded=is_loaded(),
            )
        except Exception as exc:
            await logger.awarning(
                "track3_ml_classifier_load_failed",
                error=str(exc),
                detail="ML classifier disabled — regex-only mode active",
            )
    else:
        await logger.ainfo("track3_ml_classifier_disabled_by_config")

    # --- httpx AsyncClient with HTTP/2 for Track 2 ---
    http_client: httpx.AsyncClient = httpx.AsyncClient(
        http2=True,
        timeout=settings.track2_scan_timeout_seconds,
    )
    app.state.http_client = http_client
    await logger.ainfo("httpx_client_initialized", http2=True, timeout=settings.track2_scan_timeout_seconds)

    # --- Inject shared httpx client into Track 2 client module ---
    track2_configure(http_client)

    # --- Create emit_event closure capturing redis_client ---
    async def _emit(event: FirewallEvent) -> None:
        await emit_firewall_event(
            event,
            redis_client=redis_client,
            stream_name=settings.firewall_events_stream,
        )

    # --- Register AgenticFirewall with LiteLLM ---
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

    # --- Spawn background orphan cleanup task (FIX-12) ---
    orphan_task = asyncio.create_task(cleanup_orphans())
    orphan_task.add_done_callback(
        lambda t: (
            logger.error(
                "ORPHAN_CLEANUP_TASK_DIED", extra={"error": str(t.exception())}
            )
            if not t.cancelled() and t.exception()
            else None
        )
    )
    app.state.orphan_cleanup_task = orphan_task

    # --- Startup complete ---
    await logger.ainfo(
        "application_startup_complete",
        port=4000,
        upstream_model=settings.upstream_model,
        track2_url=settings.track2_service_url,
        redis_status="connected" if redis_client else "disconnected",
        track3_stub=False,
        patterns_loaded=get_total_pattern_count(),
    )

    yield  # ---- Application runs here ----

    # --- Shutdown (FIX-12) ---
    # Cancel background task
    app.state.orphan_cleanup_task.cancel()
    await asyncio.gather(app.state.orphan_cleanup_task, return_exceptions=True)

    await http_client.aclose()
    await logger.ainfo("httpx_client_closed")

    # Close Track 3 resources
    await track3_close_http()
    await track3_close_pool()

    if redis_client is not None:
        await redis_client.aclose()
        await logger.ainfo("redis_pool_closed")


# ======================================================================
# FastAPI Application
# ======================================================================

app = FastAPI(
    title="Agentic Firewall — Core Router + State Manager",
    description="Zero-Trust API Gateway for autonomous AI agent traffic",
    version="2.0.0",
    lifespan=lifespan,
)

@app.exception_handler(StateServiceUnavailableException)
async def state_service_unavailable_handler(request: Request, exc: StateServiceUnavailableException):
    return JSONResponse(
        status_code=503,
        content={"error": "state_service_unavailable", "detail": str(exc)},
    )

@app.exception_handler(ExtractionValidationError)
async def extraction_validation_error_handler(request: Request, exc: ExtractionValidationError):
    return JSONResponse(
        status_code=503,
        content={"error": "extraction_service_unavailable", "detail": "Extraction validation failed"},
    )

@app.exception_handler(ExtractionTimeoutError)
async def extraction_timeout_error_handler(request: Request, exc: ExtractionTimeoutError):
    return JSONResponse(
        status_code=503,
        content={"error": "extraction_service_unavailable", "detail": "Extraction timed out"},
    )


# ======================================================================
# Endpoints
# ======================================================================

# G1: OpenAI tool-calling and sampling fields the agent sent are passed to the
# upstream call unchanged. A field the agent did not send is not added, so a
# request without them reaches litellm exactly as before. Explicit allowlist:
# any other body field is still dropped.
UPSTREAM_PASSTHROUGH_FIELDS: tuple = (
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "temperature",
    "max_tokens",
    "top_p",
    "stop",
    "seed",
)


@app.post("/chat/completions")
async def chat_completions(request: Request) -> JSONResponse:
    """
    Proxy endpoint for LLM chat completions.

    Performs ALL security checks BEFORE calling litellm.acompletion().
    This ensures that HTTPException(403) is raised in FastAPI's
    control flow — NOT inside LiteLLM's callback system, which
    silently swallows exceptions from hooks.

    Security pipeline:
      1. Regex pre-scan (sub-millisecond heuristic)
      2. Track 3 YAML heuristic scan (compiled patterns)
      3. Track 3 Capability Ledger build (new sessions)
      4. Track 2 Semantic Scan (LLM-based analysis)
      5. If all pass → forward to upstream LLM

    Args:
        request: The incoming FastAPI request with JSON body.

    Returns:
        JSONResponse containing the upstream LLM's response.
    """
    import time as _time
    from agentic_firewall.shared.heuristics import fast_path_regex_check
    from agentic_firewall.track1.classifier import (
        classify_trust_boundary,
        extract_content_as_string,
        extract_session_id,
        extract_tool_messages,
    )
    from agentic_firewall.track1.models import ExecutionPath

    settings: Settings = get_settings()
    body: Dict[str, Any] = await request.json()
    start_time: float = _time.monotonic()

    # Inject headers into metadata for session ID extraction
    headers_dict: Dict[str, str] = dict(request.headers)
    if "metadata" not in body:
        body["metadata"] = {}
    body["metadata"]["headers"] = headers_dict

    messages = body.get("messages", [])
    model: str = body.get("model")
    if not model:
        raise HTTPException(
            status_code=400,
            detail="Missing required field: 'model'. The firewall requires explicit model declaration from the agentic system."
        )

    # --- Session ID derivation ---
    session_id, _ = extract_session_id(headers_dict, messages)

    # ====== RUN FULL FIREWALL PIPELINE ======
    # We call async_scan_payload manually BEFORE litellm.acompletion
    # so that any HTTPException(403) is NOT swallowed by LiteLLM callbacks.
    import litellm
    firewall_instance = next(
        (cb for cb in (litellm.callbacks or []) if isinstance(cb, AgenticFirewall)),
        None,
    )
    if firewall_instance is None:
        # Never forward unscanned: a missing firewall is a refusal, not a pass.
        await logger.acritical("firewall_not_registered", session_id=session_id)
        raise HTTPException(
            status_code=503,
            detail="Firewall not initialised; request refused.",
        )
    data_dict = {
        "metadata": body.get("metadata", {}),
        "messages": messages,
    }
    await firewall_instance.async_pre_call_hook(
        user_api_key_dict={},
        cache=None,
        data=data_dict,
        call_type="completion",
    )

    # ====== ALL CHECKS PASSED — Forward to upstream LLM ======
    passthrough: Dict[str, Any] = {
        field: body[field] for field in UPSTREAM_PASSTHROUGH_FIELDS if field in body
    }
    try:
        response = await litellm.acompletion(
            model=model,
            messages=messages,
            api_base=settings.upstream_api_base,
            api_key=settings.litellm_master_key,
            metadata=body.get("metadata", {}),
            num_ctx=4096,
            **passthrough,
        )
    except Exception as exc:
        err_str = str(exc)
        if "FirewallBlockException" in err_str or "UNEXPECTED_ERROR" in err_str:
            raise HTTPException(
                status_code=403,
                detail=f"Blocked by egress scan: {err_str}",
            )
        # Re-raise as 500 if it's a legitimate upstream failure
        raise HTTPException(status_code=500, detail=err_str)

    return JSONResponse(content=response.model_dump())


@app.get("/ledger/{session_id}")
async def get_ledger_endpoint(session_id: str) -> JSONResponse:
    """
    Track 2 HTTP endpoint for Capability Ledger retrieval.

    Returns the full superset ledger JSON — each consuming track's
    Pydantic model ignores extra fields.

    Returns 404 if session not found.
    """
    ledger = await get_ledger(session_id)
    if ledger is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return JSONResponse(content=ledger.model_dump(mode="json"))


@app.get("/health")
async def health_check(request: Request) -> JSONResponse:
    """
    Health check endpoint with machine-readable status.

    Returns service status including Redis connectivity,
    Track 3 initialization state, and component registration.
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

    # Dynamically check Track 2 reachability
    track2_ok: bool = False
    http_client = getattr(request.app.state, "http_client", None)
    if http_client is not None:
        try:
            settings: Settings = get_settings()
            resp = await http_client.get(
                f"{settings.track2_service_url}/health",
                timeout=2.0,
            )
            track2_ok = resp.status_code == 200
        except Exception:
            track2_ok = False

    return JSONResponse(
        content={
            "status": status,
            "redis": "connected" if redis_ok else "disconnected",
            "track2_connected": track2_ok,
            "track3_stub": False,
            "patterns_loaded": get_total_pattern_count(),
            "litellm_callbacks_registered": callbacks_registered,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
