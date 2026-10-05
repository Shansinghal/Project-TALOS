"""
Agentic Firewall — Track 2 Prometheus Metrics (Spec §7)

Counter and histogram definitions for the /metrics endpoint.
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------

SCAN_TOTAL = Counter(
    "track2_scan_total",
    "Total scan requests processed",
    ["verdict"],
)

CACHE_HIT_TOTAL = Counter(
    "track2_cache_hit_total",
    "Total Redis cache hits",
)

QWEN_TIMEOUT_TOTAL = Counter(
    "track2_qwen_timeout_total",
    "Total Qwen inference timeouts",
)

LEDGER_FETCH_FAILURE_TOTAL = Counter(
    "track2_ledger_fetch_failure_total",
    "Total Track 3 ledger fetch failures",
)

LLM_TAG_VERIFICATION_FAILURE_TOTAL = Counter(
    "track2_llm_tag_verification_failure_total",
    "Invalid HMAC tags detected in sanitised summaries",
)

# ---------------------------------------------------------------------------
# Gauges
# ---------------------------------------------------------------------------

SEMAPHORE_QUEUE_DEPTH = Gauge(
    "track2_semaphore_queue_depth",
    "Current requests waiting for semaphore slot",
)

# ---------------------------------------------------------------------------
# Histograms
# ---------------------------------------------------------------------------

# Covers real scans (10–110 s+) up to past the 300 s Track 1 budget.
SCAN_LATENCY = Histogram(
    "track2_scan_latency_seconds",
    "End-to-end scan pipeline latency",
    buckets=[0.1, 0.5, 1.0, 3.0, 6.0, 12.0, 30.0, 60.0, 120.0, 180.0, 240.0, 300.0, 400.0],
)

# Time spent waiting for the chunk semaphore, separate from inference.
CHUNK_QUEUE_WAIT = Histogram(
    "track2_chunk_queue_wait_seconds",
    "Wait for a chunk semaphore slot before inference",
    ["phase"],  # chunk | final_pass
    buckets=[0.01, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 180.0, 300.0],
)

# Time inside the LLM call only (bounded by OLLAMA_REQUEST_TIMEOUT).
CHUNK_INFERENCE_LATENCY = Histogram(
    "track2_chunk_inference_seconds",
    "LLM inference time per chunk or final pass",
    ["phase"],  # chunk | final_pass
    buckets=[0.5, 1.0, 3.0, 6.0, 12.0, 30.0, 60.0, 90.0, 120.0, 150.0],
)

CHUNK_COUNT = Histogram(
    "track2_chunk_count",
    "Number of chunks per scan",
    buckets=[1, 2, 3, 4, 5, 8, 10, 15, 20],
)

# ---------------------------------------------------------------------------
# Tiered Context Minimization Metrics (§5.7)
# ---------------------------------------------------------------------------

TIERED_BYPASS_TOTAL = Counter(
    "track2_tiered_bypass_total",
    "Payloads routed to bypass path (skip phi4-mini)",
)

TIERED_FULL_PIPELINE_TOTAL = Counter(
    "track2_tiered_full_pipeline_total",
    "Payloads routed to full pipeline despite tiered mode being active",
)

TIERED_GATE_LATENCY = Histogram(
    "track2_tiered_gate_latency_seconds",
    "Latency of the tiered gate decision (DeBERTa + allowlist check)",
    buckets=[0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0],
)

TIERED_BYPASS_TOKEN_COUNT = Histogram(
    "track2_tiered_bypass_token_count",
    "Token count of bypass-path summaries",
    buckets=[5, 10, 15, 20, 30, 50, 80, 100],
)

TIERED_LEDGER_CROSSREF_RESULT = Counter(
    "track2_tiered_ledger_crossref_result",
    "Ledger cross-reference results by tier and outcome",
    ["tier", "result"],  # tier=bypass|full_pipeline, result=malicious|clean
)
