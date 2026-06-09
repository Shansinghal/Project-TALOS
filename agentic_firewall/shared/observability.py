"""
Agentic Firewall — Observability (Spec Section 12)

Configures structlog for structured JSON logging and OpenTelemetry
for distributed tracing. Provides the ``emit_firewall_event()`` async
helper that writes FirewallEvents to both structlog and the Redis
stream ``stream:firewall_events`` via XADD.
"""

from __future__ import annotations

import logging
import sys
from typing import Any, Optional

import structlog
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from agentic_firewall.config import Settings
from agentic_firewall.track1.models import FirewallEvent

_logger = structlog.get_logger(__name__)


# ---------------------------------------------------------------------------
# structlog Configuration
# ---------------------------------------------------------------------------

def setup_logging(settings: Settings) -> None:
    """
    Configure structlog for async-safe structured JSON logging.

    Log levels are controlled by the ``LOG_LEVEL`` environment variable.
    All log events include the fields required by Spec §12.

    Args:
        settings: Application settings containing log_level.
    """
    log_level: int = getattr(logging, settings.log_level.upper(), logging.INFO)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.dev.set_exc_info,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )

    # Also configure standard library logging for third-party libs
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stderr,
        level=log_level,
    )


# ---------------------------------------------------------------------------
# OpenTelemetry Configuration
# ---------------------------------------------------------------------------

def setup_tracing(settings: Settings) -> None:
    """
    Initialize OpenTelemetry SDK with OTLP HTTP exporter.

    Creates a TracerProvider with the service name from config and
    sets up batch span export to the configured OTLP endpoint.

    Args:
        settings: Application settings with OTEL config.
    """
    resource: Resource = Resource.create(
        {"service.name": settings.otel_service_name}
    )
    provider: TracerProvider = TracerProvider(resource=resource)
    exporter: OTLPSpanExporter = OTLPSpanExporter(
        endpoint=f"{settings.otel_exporter_otlp_endpoint}/v1/traces"
    )
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)


# ---------------------------------------------------------------------------
# FirewallEvent Emission (Spec §12 — Track 4 Integration)
# ---------------------------------------------------------------------------

async def emit_firewall_event(
    event: FirewallEvent,
    redis_client: Any = None,
    stream_name: str = "stream:firewall_events",
) -> None:
    """
    Write a FirewallEvent to both structlog and the Redis event stream.

    This function is called inside every execution path handler in the
    router — not only in post-call hooks — to ensure Track 4 can
    correlate execution path decisions with HTTP outcomes.

    Args:
        event: The FirewallEvent to emit.
        redis_client: Async Redis client for XADD. If None, only logs.
        stream_name: Redis stream name (default from Spec §14).

    Redis Stream Semantics (Spec §12):
        Uses ``XADD stream:firewall_events * field value ...``
        with ``MAXLEN ~10000`` to cap stream size.
    """
    # Convert event to dict for both logging and Redis
    event_data: dict[str, Any] = event.model_dump(mode="json")

    # structlog emission
    log_method = _logger.acritical if event.http_status == 403 else _logger.ainfo
    await log_method(
        "firewall_event",
        **event_data,
    )

    # Redis stream emission
    if redis_client is not None:
        try:
            # Convert all values to strings for Redis XADD
            stream_fields: dict[str, str] = {
                k: str(v) if v is not None else ""
                for k, v in event_data.items()
            }
            await redis_client.xadd(
                stream_name,
                stream_fields,
                maxlen=10000,
                approximate=True,
            )
        except Exception as exc:
            await _logger.aerror(
                "redis_stream_write_failed",
                event_id=event.event_id,
                error=str(exc),
            )
