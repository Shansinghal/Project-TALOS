"""
Agentic Firewall — Track 2 OpenTelemetry Tracing

Initialises the OTel tracer provider with OTLP HTTP exporter
for distributed tracing across the scan pipeline.
"""

from __future__ import annotations

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


def setup_tracing(otel_endpoint: str = "http://localhost:4317") -> None:
    """
    Initialise OTel tracer with service name 'agentic-firewall-track2'.

    Uses BatchSpanProcessor with 5s flush interval to avoid per-request
    network overhead (§11).
    """
    resource = Resource.create({"service.name": "agentic-firewall-track2"})
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(
        endpoint=f"{otel_endpoint}/v1/traces"
    )
    processor = BatchSpanProcessor(
        exporter,
        schedule_delay_millis=5000,  # 5s flush interval
    )
    provider.add_span_processor(processor)
    trace.set_tracer_provider(provider)


def get_tracer(name: str = "track2.pipeline") -> trace.Tracer:
    """Get a named tracer for span creation."""
    return trace.get_tracer(name)
