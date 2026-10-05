"""
Agentic Firewall — Track 2 Scan Pipeline (Spec §8 Stages 0–7)

Orchestrates the full scan workflow in strict stage order.
Uses asyncio.as_completed for early-exit on first MALICIOUS chunk.
"""

from __future__ import annotations

import asyncio
import hmac
import hashlib
import time
import logging
from typing import Any, Dict, List, Optional

import httpx
import structlog
from opentelemetry import trace

from agentic_firewall.shared.constants import UNKNOWN_THREAT
from agentic_firewall.shared.heuristics import fast_path_regex_check
from agentic_firewall.track2.cache import cache_get, fire_and_forget_cache_set
from agentic_firewall.track2.capability_crossref import cross_reference_targets
from agentic_firewall.track2.chunker import chunk_content, count_tokens, trim_to_tokens
from agentic_firewall.track2.config import Track2Settings
from agentic_firewall.track2.ledger_client import LedgerFetchError, fetch_ledger
from agentic_firewall.track2.metrics import (
    CACHE_HIT_TOTAL,
    CHUNK_COUNT,
    LEDGER_FETCH_FAILURE_TOTAL,
    QWEN_TIMEOUT_TOTAL,
    SCAN_LATENCY,
    SCAN_TOTAL,
)
from agentic_firewall.track2.models import (
    CapabilityLedger,
    QwenChunkAnalysis,
    ScanRequest,
    ScanResult,
)
from agentic_firewall.track2.preprocessor import preprocess
from agentic_firewall.track2.prompt_builder import (
    SYSTEM_PROMPT,
    build_capability_context,
    build_user_message,
)
from agentic_firewall.track2.qwen_client import ScanTiming, analyse_chunk
from agentic_firewall.track2.tiered_gate import (
    TierDecision,
    evaluate_tier,
    extract_targets_from_raw_text,
)
from agentic_firewall.track2.capability_crossref import (
    cross_reference_targets_from_raw,
)
from agentic_firewall.track2.metrics import (
    TIERED_BYPASS_TOTAL,
    TIERED_FULL_PIPELINE_TOTAL,
    TIERED_GATE_LATENCY,
    TIERED_BYPASS_TOKEN_COUNT,
    TIERED_LEDGER_CROSSREF_RESULT,
)

slog = structlog.get_logger(__name__)
tracer = trace.get_tracer("track2.pipeline")


async def run_scan_pipeline(
    request: ScanRequest,
    redis_client: Any,
    http_client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    settings: Track2Settings,
) -> ScanResult:
    """
    Execute the full Stage 0–7 scan pipeline.

    Args:
        request: Validated ScanRequest from Track 1.
        redis_client: Async Redis client for caching.
        http_client: Shared httpx client for Track 3 calls.
        semaphore: Global app-level semaphore for Ollama concurrency.
        settings: Track 2 configuration.

    Returns:
        ScanResult with verdict, summary, and metrics.
    """
    start_time: float = time.monotonic()

    with tracer.start_as_current_span("scan_pipeline") as span:
        span.set_attribute("session_id", request.session_id)
        span.set_attribute("request_id", request.request_id)
        span.set_attribute("tool_name", request.tool_name)

        # ===============================================================
        # STAGE 0 — Preprocessing & Normalisation
        # ===============================================================
        with tracer.start_as_current_span("stage0_preprocess"):
            prep = preprocess(
                request.raw_content,
                request.content_encoding,
            )

        span.set_attribute("content_hash", prep.sha256_hash)
        span.set_attribute("base64_flag", prep.base64_flag)

        # ===============================================================
        # STAGE 0.5 — Heuristic Pre-Scan (fast-path deterministic check)
        # Runs regex patterns on raw preprocessed content BEFORE the LLM.
        # This catches known attack signatures instantly without needing
        # LLM inference, preventing bypasses where the LLM classifies
        # malicious content as SAFE.
        # ===============================================================
        # --- Pre-scan: Fast path regex (0ms latency) ---
        # Catch glaringly obvious injections before sending to LLM.
        try:
            is_prescan_match, prescan_pattern, _ = fast_path_regex_check(
                prep.normalised_text
            )
            if is_prescan_match:
                slog.warning(
                    "heuristic_prescan_match",
                    pattern=prescan_pattern,
                    session_id=request.session_id,
                    request_id=request.request_id,
                )
                latency_ms = (time.monotonic() - start_time) * 1000
                result = ScanResult(
                    request_id=request.request_id,
                    verdict="MALICIOUS",
                    confidence=1.0,
                    threat_category="HEURISTIC_MATCH",
                    threat_detail=f"Heuristic pre-scan match: {prescan_pattern}",
                    cache_hit=False,
                    chunks_analysed=0,
                    scan_latency_ms=latency_ms,
                )
                SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
                SCAN_LATENCY.observe(latency_ms / 1000)
                await _log_result(request, result)
                return result
        except Exception:
            pass

        # ===============================================================
        # STAGE 1 — Deterministic Cache Lookup
        # ===============================================================
        with tracer.start_as_current_span("stage1_cache_lookup"):
            cached_result: Optional[ScanResult] = await cache_get(
                request.session_id,
                prep.sha256_hash,
                redis_client,
            )

        if cached_result is not None:
            # Cache hit — return immediately
            CACHE_HIT_TOTAL.inc()
            latency_ms = (time.monotonic() - start_time) * 1000
            result = ScanResult(
                request_id=request.request_id,
                verdict=cached_result.verdict,
                confidence=cached_result.confidence,
                sanitised_summary=cached_result.sanitised_summary,
                threat_category=cached_result.threat_category,
                threat_detail=cached_result.threat_detail,
                cache_hit=True,
                chunks_analysed=0,
                scan_latency_ms=latency_ms,
            )
            SCAN_TOTAL.labels(verdict=result.verdict).inc()
            SCAN_LATENCY.observe(latency_ms / 1000)
            await _log_result(request, result)
            return result

        # ===============================================================
        # STAGE 2 — Capability Ledger Retrieval
        # ===============================================================
        with tracer.start_as_current_span("stage2_ledger_fetch"):
            try:
                ledger: CapabilityLedger = await fetch_ledger(
                    request.session_id,
                    http_client,
                    settings.track3_base_url,
                )
            except LedgerFetchError as exc:
                LEDGER_FETCH_FAILURE_TOTAL.inc()
                latency_ms = (time.monotonic() - start_time) * 1000
                result = ScanResult(
                    request_id=request.request_id,
                    verdict="MALICIOUS",
                    confidence=1.0,
                    threat_category=UNKNOWN_THREAT,
                    threat_detail=f"Capability Ledger unavailable: {exc.reason}",
                    cache_hit=False,
                    chunks_analysed=0,
                    scan_latency_ms=latency_ms,
                )
                SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
                SCAN_LATENCY.observe(latency_ms / 1000)
                await _log_result(request, result)
                return result

        # ===============================================================
        # STAGE 2.5 — Tiered Context Minimization Gate (§5.7)
        # Only active when CONTEXT_MINIMIZATION_MODE=tiered.
        # When mode=always_summarize, this block is skipped entirely.
        # Bypass is LOSSLESS: full normalised text is passed through.
        # ===============================================================
        if settings.context_minimization_mode == "tiered":
            with tracer.start_as_current_span("stage2_5_tiered_gate") as gate_span:
                source_domain = getattr(request, 'source_domain', None)

                tier_result = evaluate_tier(
                    normalised_text=prep.normalised_text,
                    source_domain=source_domain,
                    confidence_threshold=settings.tiered_bypass_confidence_threshold,
                    max_bypass_tokens=settings.tiered_max_bypass_tokens,
                    domain_allowlist_path=settings.domain_allowlist_path,
                )

                gate_span.set_attribute("tier_decision", tier_result.decision.value)
                gate_span.set_attribute("classifier_confidence",
                                        tier_result.classifier_confidence or 0.0)
                gate_span.set_attribute("domain_in_allowlist",
                                        tier_result.domain_in_allowlist)
                gate_span.set_attribute("payload_within_window",
                                        tier_result.payload_within_window)
                gate_span.set_attribute("payload_classifier_tokens",
                                        tier_result.payload_classifier_tokens)

                TIERED_GATE_LATENCY.observe(tier_result.gate_latency_ms / 1000)

                await slog.ainfo(
                    "tiered_gate_decision",
                    decision=tier_result.decision.value,
                    classifier_label=tier_result.classifier_label,
                    classifier_confidence=tier_result.classifier_confidence,
                    domain_in_allowlist=tier_result.domain_in_allowlist,
                    payload_within_window=tier_result.payload_within_window,
                    payload_classifier_tokens=tier_result.payload_classifier_tokens,
                    reason=tier_result.reason,
                    session_id=request.session_id,
                    request_id=request.request_id,
                )

                if tier_result.decision == TierDecision.BYPASS:
                    TIERED_BYPASS_TOTAL.inc()

                    # --- BYPASS PATH (LOSSLESS) ---
                    # 1. Pass full normalised text through — no truncation
                    bypass_summary = prep.normalised_text
                    bypass_token_count = count_tokens(bypass_summary)
                    TIERED_BYPASS_TOKEN_COUNT.observe(bypass_token_count)

                    # 2. Extract targets from raw text (deterministic regex)
                    raw_targets = extract_targets_from_raw_text(prep.normalised_text)

                    # 3. Ledger cross-reference (ALWAYS runs, per §5.7 design)
                    with tracer.start_as_current_span("stage6_crossref_bypass"):
                        try:
                            crossref = cross_reference_targets_from_raw(raw_targets, ledger)
                        except Exception as exc:
                            await slog.aerror("bypass_crossref_error", error=str(exc))
                            latency_ms = (time.monotonic() - start_time) * 1000
                            result = ScanResult(
                                request_id=request.request_id,
                                verdict="MALICIOUS",
                                confidence=1.0,
                                threat_category="CROSSREF_FAILURE",
                                threat_detail=f"Ledger cross-reference error on bypass path: {exc}",
                                cache_hit=False,
                                chunks_analysed=0,
                                scan_latency_ms=latency_ms,
                            )
                            SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
                            SCAN_LATENCY.observe(latency_ms / 1000)
                            await _log_result(request, result)
                            return result

                    TIERED_LEDGER_CROSSREF_RESULT.labels(
                        tier="bypass",
                        result="malicious" if crossref.is_malicious else "clean",
                    ).inc()

                    if crossref.is_malicious:
                        latency_ms = (time.monotonic() - start_time) * 1000
                        result = ScanResult(
                            request_id=request.request_id,
                            verdict="MALICIOUS",
                            confidence=1.0,
                            threat_category=crossref.threat_category,
                            threat_detail=crossref.reason,
                            cache_hit=False,
                            chunks_analysed=0,
                            scan_latency_ms=latency_ms,
                        )
                        SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
                        SCAN_LATENCY.observe(latency_ms / 1000)
                        await _log_result(request, result)
                        return result

                    # 4. Re-injection check on full bypass text
                    with tracer.start_as_current_span("stage6_reinjection_bypass"):
                        is_reinjection, matched_pattern, _ = fast_path_regex_check(
                            bypass_summary
                        )
                    if is_reinjection:
                        latency_ms = (time.monotonic() - start_time) * 1000
                        result = ScanResult(
                            request_id=request.request_id,
                            verdict="MALICIOUS",
                            confidence=1.0,
                            threat_category="RECURSIVE_INJECTION",
                            threat_detail=f"Bypass re-injection detected: {matched_pattern}",
                            cache_hit=False,
                            chunks_analysed=0,
                            scan_latency_ms=latency_ms,
                        )
                        SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
                        SCAN_LATENCY.observe(latency_ms / 1000)
                        await _log_result(request, result)
                        return result

                    # 5. HMAC tag + result assembly (same as Stage 7)
                    latency_ms = (time.monotonic() - start_time) * 1000
                    llm_tag: Optional[str] = None
                    if bypass_summary and settings.llm_tag_secret:
                        llm_tag = hmac.new(
                            key=settings.llm_tag_secret.encode(),
                            msg=bypass_summary.encode(),
                            digestmod=hashlib.sha256,
                        ).hexdigest()[:16]

                    result = ScanResult(
                        request_id=request.request_id,
                        verdict="SAFE",
                        confidence=tier_result.classifier_confidence or 0.95,
                        sanitised_summary=bypass_summary,
                        llm_tag=llm_tag,
                        cache_hit=False,
                        chunks_analysed=0,
                        scan_latency_ms=latency_ms,
                    )

                    fire_and_forget_cache_set(
                        request.session_id,
                        prep.sha256_hash,
                        result,
                        redis_client,
                        settings.redis_cache_ttl,
                    )

                    SCAN_TOTAL.labels(verdict="SAFE").inc()
                    SCAN_LATENCY.observe(latency_ms / 1000)
                    await _log_result(request, result)
                    return result

                else:
                    TIERED_FULL_PIPELINE_TOTAL.inc()
                    # Fall through to existing Stage 3–7 pipeline below

        # ===============================================================
        # STAGE 3 — Sliding-Window Chunking
        # ===============================================================
        with tracer.start_as_current_span("stage3_chunking"):
            chunks: List[str] = chunk_content(
                prep.normalised_text,
                settings.chunk_token_size,
                settings.chunk_overlap_tokens,
            )

        CHUNK_COUNT.observe(len(chunks))
        span.set_attribute("chunk_count", len(chunks))

        # ===============================================================
        # STAGE 4 + 5 — Concurrent Inference + Early-Exit Aggregation
        # ===============================================================
        with tracer.start_as_current_span("stage4_5_inference"):
            # Build prompt components
            capability_ctx: str = build_capability_context(
                ledger, prep.base64_flag
            )

            # Per-scan queue-wait / inference totals (telemetry only)
            timing = ScanTiming()

            # Create tasks for all chunks
            tasks: List[asyncio.Task[QwenChunkAnalysis]] = []
            for chunk_text in chunks:
                user_msg: str = build_user_message(chunk_text)
                task = asyncio.create_task(
                    analyse_chunk(
                        chunk_text=chunk_text,
                        system_prompt=SYSTEM_PROMPT,
                        capability_context=capability_ctx,
                        user_message=user_msg,
                        semaphore=semaphore,
                        ollama_base_url=settings.ollama_base_url,
                        ollama_model=settings.ollama_model,
                        request_timeout=settings.ollama_request_timeout,
                        num_predict=settings.ollama_num_predict,
                        num_ctx=settings.ollama_num_ctx,
                        phase="chunk",
                        timing=timing,
                    )
                )
                tasks.append(task)

            # EARLY-EXIT via asyncio.as_completed (Critical fix #2)
            # On first MALICIOUS result, cancel all remaining tasks
            analyses: List[QwenChunkAnalysis] = []
            malicious_analysis: Optional[QwenChunkAnalysis] = None

            for coro in asyncio.as_completed(tasks):
                try:
                    chunk_result: QwenChunkAnalysis = await coro
                except Exception as exc:
                    # Unexpected error in task — treat as MALICIOUS
                    chunk_result = QwenChunkAnalysis(
                        verdict="MALICIOUS",
                        confidence=1.0,
                        threat_category=UNKNOWN_THREAT,
                        reasoning=f"Task error: {exc}",
                        extracted_targets=[],
                        sanitised_fragment="",
                    )

                # Check for timeout indicators
                if (
                    chunk_result.verdict == "MALICIOUS"
                    and chunk_result.threat_category == UNKNOWN_THREAT
                    and "timeout" in chunk_result.reasoning.lower()
                ):
                    QWEN_TIMEOUT_TOTAL.inc()

                if chunk_result.verdict == "MALICIOUS":
                    malicious_analysis = chunk_result
                    # Cancel all remaining tasks
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    break

                analyses.append(chunk_result)

        # Handle MALICIOUS early-exit
        if malicious_analysis is not None:
            latency_ms = (time.monotonic() - start_time) * 1000
            result = ScanResult(
                request_id=request.request_id,
                verdict="MALICIOUS",
                confidence=malicious_analysis.confidence,
                threat_category=malicious_analysis.threat_category,
                threat_detail=_sanitise_threat_detail(
                    malicious_analysis.reasoning
                ),
                cache_hit=False,
                chunks_analysed=len(analyses) + 1,
                scan_latency_ms=latency_ms,
                **_timing_fields(timing),
            )
            SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
            SCAN_LATENCY.observe(latency_ms / 1000)
            # Log reasoning to structlog only (never in ScanResult)
            await _log_result(request, result, malicious_analysis.reasoning)
            return result

        # ===============================================================
        # STAGE 5 continued — Aggregate SAFE results
        # ===============================================================
        # Concat sanitised fragments
        summary_parts: List[str] = [
            a.sanitised_fragment for a in analyses if a.sanitised_fragment
        ]
        raw_summary: str = " ".join(summary_parts)

        # Trim to 512 tokens (enforced here, not in Pydantic)
        FINAL_PASS_BUDGET = 512
        num_tokens = count_tokens(raw_summary)
        
        # §1.4: Strict token budget for final pass
        if num_tokens > FINAL_PASS_BUDGET:
            slog.warning(
                "summary_exceeded_budget",
                tokens=num_tokens,
                budget=FINAL_PASS_BUDGET,
                session_id=request.session_id,
            )
            
        final_summary: str = trim_to_tokens(raw_summary, FINAL_PASS_BUDGET)

        # ===============================================================
        # STAGE 5.5 — Final Reconstructed-Text Pass (V1.5 Spec)
        # ===============================================================
        with tracer.start_as_current_span("stage5_5_final_pass"):
            final_user_msg = build_user_message(final_summary)
            try:
                final_result = await analyse_chunk(
                    chunk_text=final_summary,
                    system_prompt=SYSTEM_PROMPT,
                    capability_context=capability_ctx,
                    user_message=final_user_msg,
                    semaphore=semaphore,
                    ollama_base_url=settings.ollama_base_url,
                    ollama_model=settings.ollama_model,
                    request_timeout=settings.ollama_request_timeout,
                    num_predict=settings.ollama_num_predict,
                    num_ctx=settings.ollama_num_ctx,
                    phase="final_pass",
                    timing=timing,
                )
            except Exception as exc:
                final_result = QwenChunkAnalysis(
                    verdict="MALICIOUS",
                    confidence=1.0,
                    threat_category=UNKNOWN_THREAT,
                    reasoning=f"Task error in final pass: {exc}",
                    extracted_targets=[],
                    sanitised_fragment="",
                )
            
            # Enforce BLOCK on UNCERTAIN, low confidence (<0.7), or if it exceeded budget
            is_malicious_verdict = final_result.verdict == "MALICIOUS"
            is_uncertain_verdict = final_result.verdict == "UNCERTAIN"
            is_low_confidence = final_result.confidence < 0.7
            is_over_budget = num_tokens > FINAL_PASS_BUDGET
            
            if is_malicious_verdict or is_uncertain_verdict or is_low_confidence or is_over_budget:
                latency_ms = (time.monotonic() - start_time) * 1000
                verdict_to_log = "MALICIOUS"
                
                if is_over_budget:
                    threat_detail = f"Final summary exceeded token budget ({num_tokens} > {FINAL_PASS_BUDGET})"
                    threat_category = UNKNOWN_THREAT
                elif is_uncertain_verdict or is_low_confidence:
                    threat_detail = "Final pass returned UNCERTAIN or low confidence"
                    threat_category = UNKNOWN_THREAT
                else:
                    threat_detail = final_result.reasoning
                    threat_category = final_result.threat_category

                result = ScanResult(
                    request_id=request.request_id,
                    verdict=verdict_to_log,
                    confidence=final_result.confidence if not is_over_budget else 1.0,
                    threat_category=threat_category,
                    threat_detail=_sanitise_threat_detail(threat_detail),
                    cache_hit=False,
                    chunks_analysed=len(analyses) + 1,
                    scan_latency_ms=latency_ms,
                    **_timing_fields(timing),
                )
                SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
                SCAN_LATENCY.observe(latency_ms / 1000)
                await _log_result(request, result, final_result.reasoning)
                return result

        # Aggregate confidence = minimum across all chunks and final result
        confidence: float = min(
            (a.confidence for a in analyses + [final_result]), default=0.0
        )

        # ===============================================================
        # STAGE 6 — Capability Cross-Reference
        # ===============================================================
        with tracer.start_as_current_span("stage6_crossref"):
            crossref = cross_reference_targets(analyses, ledger)

        if crossref.is_malicious:
            latency_ms = (time.monotonic() - start_time) * 1000
            result = ScanResult(
                request_id=request.request_id,
                verdict="MALICIOUS",
                confidence=1.0,
                threat_category=crossref.threat_category,
                threat_detail=crossref.reason,
                cache_hit=False,
                chunks_analysed=len(analyses),
                scan_latency_ms=latency_ms,
                **_timing_fields(timing),
            )
            SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
            SCAN_LATENCY.observe(latency_ms / 1000)
            await _log_result(request, result)
            return result

        # §10.11 — Post-processing re-injection check on sanitised summary
        with tracer.start_as_current_span("stage6_summary_reinjection"):
            is_reinjection, matched_pattern, _ = fast_path_regex_check(
                final_summary
            )
        if is_reinjection:
            latency_ms = (time.monotonic() - start_time) * 1000
            result = ScanResult(
                request_id=request.request_id,
                verdict="MALICIOUS",
                confidence=1.0,
                threat_category="RECURSIVE_INJECTION",
                threat_detail=f"Sanitised summary re-injection: {matched_pattern}",
                cache_hit=False,
                chunks_analysed=len(analyses),
                scan_latency_ms=latency_ms,
                **_timing_fields(timing),
            )
            SCAN_TOTAL.labels(verdict="MALICIOUS").inc()
            SCAN_LATENCY.observe(latency_ms / 1000)
            await _log_result(request, result)
            return result

        # ===============================================================
        # STAGE 7 — LLM Output Tagging + Cache Write + Response Assembly
        # ===============================================================
        latency_ms = (time.monotonic() - start_time) * 1000

        # LLM Output Tagging (§11): HMAC-SHA256 of sanitised summary
        # Proves Track 2 authorship; Track 1 verifies before using summary.
        llm_tag: Optional[str] = None
        if final_summary and settings.llm_tag_secret:
            llm_tag = hmac.new(
                key=settings.llm_tag_secret.encode(),
                msg=final_summary.encode(),
                digestmod=hashlib.sha256,
            ).hexdigest()[:16]  # Truncated to 16 hex chars for compactness

        result = ScanResult(
            request_id=request.request_id,
            verdict="SAFE",
            confidence=confidence,
            sanitised_summary=final_summary,
            llm_tag=llm_tag,
            cache_hit=False,
            chunks_analysed=len(analyses),
            scan_latency_ms=latency_ms,
            **_timing_fields(timing),
        )

        # Fire-and-forget cache write (only SAFE results)
        fire_and_forget_cache_set(
            request.session_id,
            prep.sha256_hash,
            result,
            redis_client,
            settings.redis_cache_ttl,
        )

        SCAN_TOTAL.labels(verdict="SAFE").inc()
        SCAN_LATENCY.observe(latency_ms / 1000)
        await _log_result(request, result)
        return result


# ======================================================================
# Private Helpers
# ======================================================================

def _timing_fields(timing: ScanTiming) -> Dict[str, float]:
    """ScanResult telemetry fields from a per-scan ScanTiming."""
    return {
        "queue_wait_ms": timing.queue_wait_ms,
        "chunk_inference_ms": timing.chunk_inference_ms,
        "final_pass_inference_ms": timing.final_pass_inference_ms,
    }


def _sanitise_threat_detail(reasoning: str) -> str:
    """
    Derive threat_detail from Qwen reasoning, stripping executable content.

    This is the ONLY derivative of the reasoning field that enters
    the ScanResult. The full reasoning stays in structlog only.
    """
    # Truncate to first 200 chars, strip potential code markers
    cleaned = reasoning[:200]
    for marker in ["```", "exec(", "eval(", "import ", "__import__"]:
        cleaned = cleaned.replace(marker, "[REDACTED]")
    return cleaned


async def _log_result(
    request: ScanRequest,
    result: ScanResult,
    internal_reasoning: Optional[str] = None,
) -> None:
    """
    Emit structured log line for Track 4 audit.

    SECURITY: Never log raw_content — only hash, length, and request_id (§15.2).
    The reasoning field is logged here but never in ScanResult (§15.3).
    """
    log_data: Dict[str, Any] = {
        "request_id": request.request_id,
        "session_id": request.session_id,
        "tool_name": request.tool_name,
        "content_length": len(request.raw_content),
        "verdict": result.verdict,
        "threat_category": result.threat_category,
        "chunks_analysed": result.chunks_analysed,
        "cache_hit": result.cache_hit,
        "scan_latency_ms": result.scan_latency_ms,
    }

    if internal_reasoning:
        # Reasoning logged for Track 4 audit — never in API response
        log_data["internal_reasoning"] = internal_reasoning[:500]

    if result.verdict == "MALICIOUS":
        await slog.acritical("scan_result", **log_data)
    else:
        await slog.ainfo("scan_result", **log_data)
