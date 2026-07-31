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

SCAN_LATENCY = Histogram(
    "track2_scan_latency_seconds",
    "End-to-end scan pipeline latency",
    buckets=[0.1, 0.5, 1.0, 3.0, 6.0, 12.0],
)

CHUNK_COUNT = Histogram(
    "track2_chunk_count",
    "Number of chunks per scan",
    buckets=[1, 2, 3, 4, 5, 8, 10, 15, 20],
)

