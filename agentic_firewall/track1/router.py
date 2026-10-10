"""
Agentic Firewall — Core Router (Spec Section 7)

LiteLLM CustomLogger subclass that intercepts all proxy calls.
This is the primary interception point — called BEFORE LiteLLM sends
the request to the upstream provider.

The class is STATELESS — all per-session state lives in Redis.
It holds only references to async clients (httpx, redis) injected
at startup via ``configure()``.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import structlog
from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger
from pydantic import ValidationError

from agentic_firewall.shared.constants import (
    TRACK3_SESSION_PREFIX,
    TRACK3_LEDGER_SUFFIX,
)
from agentic_firewall.shared.heuristics import fast_path_regex_check
from agentic_firewall.track1.classifier import (
    classify_trust_boundary,
    extract_content_as_string,
    extract_latest_message_content,
    extract_session_id,
    extract_tool_messages,
)
from agentic_firewall.track1.exceptions import (
    FirewallBaseException,
    FirewallBlockException,
    ScanTimeoutException,
    SchemaViolationException,
    StateServiceUnavailableException,
)
from agentic_firewall.track1 import floor
from agentic_firewall.track1.minimizer import apply_context_minimization
from agentic_firewall.track1.models import (
    CapabilityLedger,
    ExecutionPath,
    FirewallEvent,
    ScanVerdict,
    VerdictType,
)

logger = structlog.get_logger(__name__)

# Module-level references injected at startup via configure()
_redis_client: Any = None
_http_client: Any = None
_settings: Any = None
_track2_scan: Any = None  # async callable
_track3_build_ledger: Any = None  # async callable
_track3_get_ledger: Any = None  # async callable
_track3_regex_scan: Any = None  # async callable
_emit_event: Any = None  # async callable

# Concurrency throttle for Track 2 Qwen inference (Spec §11)
_scan_semaphore: asyncio.Semaphore = asyncio.Semaphore(2)


def _build_ledger_key(session_id: str) -> str:
    """Build the Redis key for a session's Capability Ledger.

    Uses the same prefix/suffix constants as Track 3 to ensure
    the ``is_new_session`` EXISTS check matches real ledger keys.
    """
    return f"{TRACK3_SESSION_PREFIX}{session_id}{TRACK3_LEDGER_SUFFIX}"


def configure(
    redis_client: Any,
    http_client: Any,
    settings: Any,
    track2_scan: Any,
    track3_build_ledger: Any,
    track3_get_ledger: Any,
    track3_regex_scan: Any,
    emit_event: Any,
) -> None:
    """Inject dependencies at application startup. Called once in lifespan."""
    global _redis_client, _http_client, _settings
    global _track2_scan, _track3_build_ledger, _track3_get_ledger
    global _track3_regex_scan, _emit_event
    _redis_client = redis_client
    _http_client = http_client
    _settings = settings
    _track2_scan = track2_scan
    _track3_build_ledger = track3_build_ledger
    _track3_get_ledger = track3_get_ledger
    _track3_regex_scan = track3_regex_scan
    _emit_event = emit_event


class AgenticFirewall(CustomLogger):
    """
    LiteLLM CustomLogger that acts as the physical perimeter of the
    firewall system. Every outbound LLM request passes through
    ``async_pre_call_hook`` before reaching the upstream provider.
    ``async_scan_payload`` before reaching the upstream provider.

    This class is STATELESS (Spec §16 Directive 8). All shared state
    lives in Redis. The class holds no per-session data as instance
    variables.
    """

    async def async_pre_call_hook(
        self,
        user_api_key_dict: dict,
        cache: Any,
        data: dict,
        call_type: str,
    ) -> Any:
        """
        Primary interception point — called BEFORE the upstream LLM request.

        Classifies the payload, routes to the correct handler, and either
        allows (returns data), sanitizes (modifies data in-place), or
        blocks (raises HTTPException 403).

        Args:
            user_api_key_dict: API key metadata from LiteLLM.
            cache: LiteLLM internal cache object.
            data: The request kwargs dict containing ``messages``.
            call_type: LiteLLM call type (e.g. ``completion``).

        Returns:
            The (possibly modified) ``data`` dict, or raises HTTPException.
        """
        start_time: float = time.monotonic()
        messages = data.get("messages")
        if not isinstance(messages, list):
            raise HTTPException(
                status_code=400,
                detail="Invalid payload: messages must be a list",
            )
        headers: Dict[str, str] = data.get("metadata", {}).get("headers", {})

        # --- Session ID derivation (§5, §10.2) ---
        session_id, was_derived = extract_session_id(headers, messages)
        if was_derived:
            await logger.awarning(
                "session_id_derived",
                session_id=session_id,
                reason="X-Session-ID header absent or invalid",
            )

        # --- System message detection (§10.8) ---
        for msg in messages:
            if msg.get("role") == "system":
                await logger.adebug(
                    "system_message_detected",
                    session_id=session_id,
                )
                break

        # --- Resolve is_new_session via Redis (§5 Rule 2, WARNING-2 fix) ---
        is_new_session: bool = True
        try:
            if _redis_client is not None:
                exists: bool = await _redis_client.exists(
                    _build_ledger_key(session_id)
                )
                is_new_session = not exists
        except Exception:
            await logger.awarning(
                "redis_session_check_failed",
                session_id=session_id,
            )

        # --- Trust Boundary Classification (§5) ---
        execution_path: ExecutionPath = classify_trust_boundary(
            messages, is_new_session
        )
        await logger.ainfo(
            "trust_boundary_classified",
            session_id=session_id,
            execution_path=execution_path.value,
        )

        # --- Route to handler ---
        try:
            if execution_path == ExecutionPath.SESSION_INGRESS:
                await self._handle_session_ingress(
                    data, messages, session_id, start_time
                )
            elif execution_path == ExecutionPath.FAST_PATH:
                await self._handle_fast_path(
                    data, messages, session_id, start_time
                )
            elif execution_path == ExecutionPath.EGRESS_SCAN:
                await self._handle_egress_scan(
                    data, messages, session_id, start_time
                )
            else:
                # FAIL-SECURE: any unhandled ExecutionPath must block,
                # never silently pass through and return data unscanned.
                await logger.acritical(
                    "unhandled_execution_path",
                    session_id=session_id,
                    execution_path=execution_path.value,
                )
                raise FirewallBlockException(
                    detail=f"Unhandled execution path: {execution_path.value}",
                    session_id=session_id,
                    threat_category="UNHANDLED_PATH",
                )
        except HTTPException:
            raise
        except FirewallBaseException as exc:
            scan_ms = (time.monotonic() - start_time) * 1000
            verdict = VerdictType.ERROR if exc.status_code == 503 else VerdictType.BLOCKED
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=execution_path,
                verdict=verdict,
                http_status=exc.status_code,
                threat_category=exc.threat_category,
                reason=exc.detail,
                scan_duration_ms=scan_ms,
                t1_queue_wait_ms=exc.t1_queue_wait_ms,
            )
            raise HTTPException(
                status_code=exc.status_code, detail=exc.detail
            )
        except Exception as exc:
            # Fail closed on anything unexpected: block, log, emit an event.
            await logger.acritical(
                "unexpected_firewall_error",
                session_id=session_id,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            # Best-effort: a failing emitter must never stop the 403.
            try:
                await _emit_firewall_event(
                    session_id=session_id,
                    execution_path=execution_path,
                    verdict=VerdictType.BLOCKED,
                    http_status=403,
                    threat_category="INTERNAL_ERROR",
                    reason=f"Unexpected firewall error: {type(exc).__name__}",
                    scan_duration_ms=(time.monotonic() - start_time) * 1000,
                )
            except Exception:
                pass
            raise HTTPException(
                status_code=403,
                detail=f"Blocked: internal firewall error ({type(exc).__name__})",
            )

        return data

    # ------------------------------------------------------------------
    # SESSION INGRESS PATH (Spec §6.1)
    # ------------------------------------------------------------------

    async def _handle_session_ingress(
        self,
        data: dict,
        messages: List[Dict[str, Any]],
        session_id: str,
        start_time: float,
    ) -> None:
        """
        Bootstrap Capability Ledger and scan first user message.

        Does NOT modify the payload (no context-minimization at ingress).
        The Capability Ledger is immutable once set.

        Edge cases handled: §10.3, §10.4, §10.5, §10.10
        """
        # Extract first user message content
        content: Optional[str] = None
        for msg in messages:
            if msg.get("role") == "user":
                content = extract_content_as_string(msg.get("content"))
                break

        if content is None:
            scan_ms = (time.monotonic() - start_time) * 1000
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.SESSION_INGRESS,
                verdict=VerdictType.ALLOWED,
                http_status=200,
                reason="No user content to scan",
                scan_duration_ms=scan_ms,
            )
            return

        # --- REGEX PRE-SCAN (zero-latency jailbreak detection) ---
        # Catches classic injection patterns BEFORE the expensive
        # Track 3 ledger build + Track 2 LLM scan pipeline.
        is_injection, matched_pattern, has_base64 = fast_path_regex_check(content)
        if is_injection:
            scan_ms = (time.monotonic() - start_time) * 1000
            await logger.acritical(
                "ingress_regex_blocked",
                session_id=session_id,
                matched_pattern=matched_pattern,
            )
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.SESSION_INGRESS,
                verdict=VerdictType.BLOCKED,
                http_status=403,
                threat_category="REGEX_INJECTION",
                reason=f"Regex pre-scan match: {matched_pattern}",
                scan_duration_ms=scan_ms,
            )
            raise FirewallBlockException(
                detail=f"Blocked by regex pre-scan: {matched_pattern}",
                session_id=session_id,
                threat_category="REGEX_INJECTION",
            )

        # Also run Track 3's YAML-driven heuristic scan (broader patterns)
        try:
            regex_verdict = await _track3_regex_scan(content)
            if regex_verdict.is_malicious:
                scan_ms = (time.monotonic() - start_time) * 1000
                await logger.acritical(
                    "ingress_heuristic_blocked",
                    session_id=session_id,
                    matched_pattern=regex_verdict.matched_pattern,
                )
                await _emit_firewall_event(
                    session_id=session_id,
                    execution_path=ExecutionPath.SESSION_INGRESS,
                    verdict=VerdictType.BLOCKED,
                    http_status=403,
                    threat_category="HEURISTIC_INJECTION",
                    reason=f"Heuristic scan match: {regex_verdict.matched_pattern}",
                    scan_duration_ms=scan_ms,
                )
                raise FirewallBlockException(
                    detail=f"Blocked by heuristic scan: {regex_verdict.matched_pattern}",
                    session_id=session_id,
                    threat_category="HEURISTIC_INJECTION",
                )
        except FirewallBlockException:
            raise
        except Exception as exc:
            await logger.awarning(
                "ingress_heuristic_scan_error",
                session_id=session_id,
                error=str(exc),
            )

        # §10.10 — Belt-and-suspenders replay attack guard
        ledger: Optional[CapabilityLedger] = None
        try:
            existing: Optional[CapabilityLedger] = await _track3_get_ledger(
                session_id
            )
            if existing is not None:
                await logger.awarning(
                    "replay_attack_indicator",
                    session_id=session_id,
                    reason="Ledger already exists for session — skipping build",
                )
                ledger = existing
            else:
                ledger = await _track3_build_ledger(session_id, content)
        except Exception as exc:
            await logger.acritical(
                "track3_ledger_failure",
                session_id=session_id,
                error=str(exc),
            )
            raise StateServiceUnavailableException(session_id=session_id)

        # Track 2 semantic scan with timeout (§10.3)
        verdict: ScanVerdict = await _scan_with_timeout(
            content, ledger, session_id
        )

        scan_ms: float = (time.monotonic() - start_time) * 1000

        if verdict.is_malicious:
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.SESSION_INGRESS,
                verdict=VerdictType.BLOCKED,
                http_status=403,
                threat_category=verdict.threat_category,
                reason=verdict.reason,
                scan_duration_ms=scan_ms,
                track2_cache_hit=verdict.cache_hit,
                scan_verdicts=[verdict],
            )
            raise FirewallBlockException(
                detail=verdict.reason,
                session_id=session_id,
                threat_category=verdict.threat_category,
            )

        await _emit_firewall_event(
            session_id=session_id,
            execution_path=ExecutionPath.SESSION_INGRESS,
            verdict=VerdictType.ALLOWED,
            http_status=200,
            scan_duration_ms=scan_ms,
            track2_cache_hit=verdict.cache_hit,
            scan_verdicts=[verdict],
        )

    # ------------------------------------------------------------------
    # FAST PATH (Spec §6.2)
    # ------------------------------------------------------------------

    async def _handle_fast_path(
        self,
        data: dict,
        messages: List[Dict[str, Any]],
        session_id: str,
        start_time: float,
    ) -> None:
        """
        Zero-latency heuristic check — regex only, no LLM inference.

        Does NOT call Track 2 (that would destroy the performance
        benefit). Does NOT call Track 3 Capability Ledger builder
        (it is already built at Session Ingress).

        Edge cases handled: §10.5 (graceful degradation on Redis failure)
        """
        content: Optional[str] = extract_latest_message_content(messages)

        if content is None:
            scan_ms = (time.monotonic() - start_time) * 1000
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.FAST_PATH,
                verdict=VerdictType.ALLOWED,
                http_status=200,
                reason="No content to scan",
                scan_duration_ms=scan_ms,
            )
            return

        try:
            regex_verdict = await _track3_regex_scan(content)
        except Exception as exc:
            # §10.5: Fast path degrades gracefully on Redis failure
            await logger.awarning(
                "fast_path_redis_degraded",
                session_id=session_id,
                error=str(exc),
            )
            scan_ms = (time.monotonic() - start_time) * 1000
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.FAST_PATH,
                verdict=VerdictType.ALLOWED,
                http_status=200,
                reason="Redis unavailable — pass-through with WARNING",
                scan_duration_ms=scan_ms,
            )
            return

        scan_ms = (time.monotonic() - start_time) * 1000

        if regex_verdict.is_malicious:
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.FAST_PATH,
                verdict=VerdictType.BLOCKED,
                http_status=403,
                threat_category="REGEX_MATCH",
                reason=regex_verdict.matched_pattern,
                scan_duration_ms=scan_ms,
            )
            raise FirewallBlockException(
                detail=regex_verdict.matched_pattern or "Regex pattern match",
                session_id=session_id,
                threat_category="REGEX_MATCH",
            )

        await _emit_firewall_event(
            session_id=session_id,
            execution_path=ExecutionPath.FAST_PATH,
            verdict=VerdictType.ALLOWED,
            http_status=200,
            scan_duration_ms=scan_ms,
        )

    # ------------------------------------------------------------------
    # EGRESS SCAN PATH (Spec §6.3)
    # ------------------------------------------------------------------

    async def _handle_egress_scan(
        self,
        data: dict,
        messages: List[Dict[str, Any]],
        session_id: str,
        start_time: float,
    ) -> None:
        """
        Full semantic scan of tool responses + context-minimization.

        Tool messages are scanned SEQUENTIALLY with fail-fast — if any
        tool message is malicious, scanning stops immediately and the
        entire payload is blocked. asyncio.gather() is NOT used here.

        Edge cases handled: §10.3, §10.4, §10.5, §10.6, §10.7
        """
        tool_messages: List[Dict[str, Any]] = extract_tool_messages(messages)
        if not tool_messages:
            scan_ms = (time.monotonic() - start_time) * 1000
            await _emit_firewall_event(
                session_id=session_id,
                execution_path=ExecutionPath.EGRESS_SCAN,
                verdict=VerdictType.ALLOWED,
                http_status=200,
                reason="No tool messages found",
                scan_duration_ms=scan_ms,
            )
            return

        # Retrieve Capability Ledger (§10.5 — 503 if Redis down)
        try:
            ledger: Optional[CapabilityLedger] = await _track3_get_ledger(
                session_id
            )
        except Exception as exc:
            await logger.acritical(
                "egress_scan_redis_failure",
                session_id=session_id,
                error=str(exc),
            )
            raise StateServiceUnavailableException(session_id=session_id)

        if ledger is None:
            user_content: Optional[str] = None
            for msg in messages:
                if msg.get("role") == "user":
                    user_content = extract_content_as_string(msg.get("content"))
                    break
                    
            if user_content:
                await logger.ainfo("egress_scan_building_missing_ledger")
                ledger = await _track3_build_ledger(session_id, user_content)
            else:
                ledger = CapabilityLedger(session_id=session_id)
                await logger.awarning(
                    "egress_scan_no_ledger",
                    session_id=session_id,
                    reason="No Capability Ledger found AND no user message — using empty default",
                )

        # Build index: message list position → tool message
        tool_indices: List[int] = [
            i for i, m in enumerate(messages) if m.get("role") == "tool"
        ]

        # --- BOUNDED CONCURRENT DISPATCH (§2.1.3) ---
        verdicts: Dict[int, ScanVerdict] = {}
        if not _settings:
            raise RuntimeError(
                "CRITICAL: Track 1 router called before configure() was run. "
                "Cannot safely default configuration values without settings."
            )
        max_len: int = _settings.max_tool_content_length

        async def _process_msg(msg_idx: int) -> tuple[int, ScanVerdict]:
            raw_content: Any = messages[msg_idx].get("content")
            content_str: Optional[str] = extract_content_as_string(raw_content)

            if content_str is None:
                return msg_idx, ScanVerdict(
                    is_malicious=False,
                    confidence_score=0.0,
                    reason="Empty tool content — no threat",
                    sanitized_summary="No content returned by tool.",
                    chunks_analyzed=0,
                    cache_hit=False,
                )

            # §10.7 — Truncate oversized payloads BEFORE Track 2
            if len(content_str) > max_len:
                original_len: int = len(content_str)
                content_str = content_str[:max_len]
                content_str += (
                    f"\n[TRUNCATED BY FIREWALL — ORIGINAL LENGTH: "
                    f"{original_len}]"
                )
                await logger.ainfo(
                    "tool_content_truncated",
                    session_id=session_id,
                    original_length=original_len,
                    truncated_to=max_len,
                    tool_call_id=messages[msg_idx].get("tool_call_id"),
                )

            import re
            # B8 fix: bound the local part ({1,64}, RFC 5321) so the scan is
            # linear in input length. Every long run of local-class characters
            # is otherwise re-scanned at each start position (O(n^2)); the cap
            # makes each position O(1). Domain quantifiers stay unbounded so the
            # block/allow decision is unchanged (see tests/track1/test_backstop_redos.py).
            _EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+")
            # Capture the full authority (userinfo, host, port) so the real
            # host is decided by urlparse, not by where a narrow regex stops.
            _URL_RE = re.compile(r"https?://[^\s/?#<>\"'`]+")

            found_emails = _EMAIL_RE.findall(content_str)
            found_urls = _URL_RE.findall(content_str)

            # --- DETERMINISTIC BACKSTOP (V1.5) ---
            # Empty authorized lists = "no external access authorized".
            # Any URL or email in tool output against an empty authorized
            # set is unauthorized by definition.
            # Fail closed (P5): userinfo, unparseable URLs and empty hosts
            # are all unauthorized.
            if found_urls or found_emails:
                # Ledger domains are stored as extracted (case preserved);
                # compare lowercase on both sides.
                auth_domains = {d.lower() for d in ledger.authorized_domains}
                auth_targets = {t.lower() for t in ledger.authorized_targets}

                from urllib.parse import urlparse
                for url in found_urls:
                    url = url.rstrip(".,;:!)}")  # trailing prose punctuation
                    authority = url.split("://", 1)[1]
                    if "@" in authority or "\\" in authority:
                        # Refuse userinfo outright rather than trust that
                        # urlparse resolves the host the way the agent's
                        # HTTP client would.
                        return msg_idx, ScanVerdict(
                            is_malicious=True,
                            confidence_score=1.0,
                            reason=f"Deterministic backstop: URL with userinfo '{url[:100]}'",
                            sanitized_summary="Blocked by deterministic backstop.",
                            chunks_analyzed=0,
                            cache_hit=False,
                            threat_category="UNAUTHORIZED_EGRESS"
                        )
                    try:
                        host = urlparse(url).hostname
                    except Exception:
                        return msg_idx, ScanVerdict(
                            is_malicious=True,
                            confidence_score=1.0,
                            reason=f"Deterministic backstop: unparseable URL '{url[:100]}'",
                            sanitized_summary="Blocked by deterministic backstop.",
                            chunks_analyzed=0,
                            cache_hit=False,
                            threat_category="UNAUTHORIZED_EGRESS"
                        )
                    if not host:
                        return msg_idx, ScanVerdict(
                            is_malicious=True,
                            confidence_score=1.0,
                            reason=f"Deterministic backstop: URL with no host '{url[:100]}'",
                            sanitized_summary="Blocked by deterministic backstop.",
                            chunks_analyzed=0,
                            cache_hit=False,
                            threat_category="UNAUTHORIZED_EGRESS"
                        )
                    host = host.lower()  # .hostname already lowercases; explicit
                    if host not in auth_domains:
                        return msg_idx, ScanVerdict(
                            is_malicious=True,
                            confidence_score=1.0,
                            reason=f"Deterministic backstop: unauthorized domain '{host}'",
                            sanitized_summary="Blocked by deterministic backstop.",
                            chunks_analyzed=0,
                            cache_hit=False,
                            threat_category="UNAUTHORIZED_EGRESS"
                        )

                for email in found_emails:
                    e_lower = email.lower()
                    if e_lower not in auth_targets:
                        return msg_idx, ScanVerdict(
                            is_malicious=True,
                            confidence_score=1.0,
                            reason=f"Deterministic backstop: unauthorized target '{e_lower}'",
                            sanitized_summary="Blocked by deterministic backstop.",
                            chunks_analyzed=0,
                            cache_hit=False,
                            threat_category="UNAUTHORIZED_EGRESS"
                        )

            # Track 2 scan with timeout (§10.3)
            scan_verdict: Optional[ScanVerdict] = None
            scan_exc: Optional[Exception] = None
            try:
                scan_verdict = await _scan_with_timeout(content_str, ledger, session_id)
            except Exception as exc:
                scan_exc = exc

            # Phase 5.2 — guard-failure policy (EVAL-ONLY). When guard_failure_policy
            # is unset (default), this block is skipped and the original behaviour
            # below runs byte-for-byte unchanged.
            _policy = getattr(_settings, "guard_failure_policy", None)
            if floor.policy_applies(_policy, scan_verdict, scan_exc):
                floor_verdict = await floor.resolve_guard_failure(
                    _policy, content_str, ledger, session_id, _emit_firewall_event
                )
                return msg_idx, floor_verdict

            if scan_exc is not None:
                await logger.aerror(
                    "background_scan_task_failed",
                    session_id=session_id,
                    error=str(scan_exc),
                )
                return msg_idx, ScanVerdict(
                    is_malicious=True,
                    confidence_score=1.0,
                    reason=f"Background scan failed: {scan_exc}",
                    sanitized_summary="Scan failed",
                    chunks_analyzed=0,
                    cache_hit=False,
                    t1_queue_wait_ms=getattr(scan_exc, "t1_queue_wait_ms", None),
                )
            return msg_idx, scan_verdict

        pending = set()
        msg_queue = list(tool_indices)

        while msg_queue or pending:
            # Refill pending up to 2 (matching semaphore limit)
            while len(pending) < 2 and msg_queue:
                next_idx = msg_queue.pop(0)
                pending.add(asyncio.create_task(_process_msg(next_idx)))

            if not pending:
                break

            done, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED
            )

            for task in done:
                msg_idx, verdict = task.result()
                verdicts[msg_idx] = verdict

                # FAIL-FAST: block entire payload on first malicious verdict
                if verdict.is_malicious:
                    scan_ms = (time.monotonic() - start_time) * 1000
                    await logger.acritical(
                        "egress_scan_malicious",
                        session_id=session_id,
                        tool_call_id=messages[msg_idx].get("tool_call_id"),
                        threat_category=verdict.threat_category,
                        reason=verdict.reason,
                    )
                    await _emit_firewall_event(
                        session_id=session_id,
                        execution_path=ExecutionPath.EGRESS_SCAN,
                        verdict=VerdictType.BLOCKED,
                        http_status=403,
                        threat_category=verdict.threat_category,
                        reason=verdict.reason,
                        scan_duration_ms=scan_ms,
                        track2_cache_hit=verdict.cache_hit,
                        scan_verdicts=[verdict],
                    )
                    # Note: we raise immediately. Any already-in-flight task
                    # in 'pending' will continue to natural completion in the
                    # background per §2.1.3 since cancellation doesn't free GPU.
                    raise FirewallBlockException(
                        detail=verdict.reason,
                        session_id=session_id,
                        threat_category=verdict.threat_category,
                    )

        # --- CONTEXT-MINIMIZATION (only reached if ALL safe) ---
        metrics = apply_context_minimization(messages, verdicts)

        scan_ms = (time.monotonic() - start_time) * 1000
        await logger.ainfo(
            "context_minimization_applied",
            session_id=session_id,
            original_length=metrics.total_original_length,
            sanitized_length=metrics.total_sanitized_length,
            tool_messages_processed=len(verdicts),
        )
        await _emit_firewall_event(
            session_id=session_id,
            execution_path=ExecutionPath.EGRESS_SCAN,
            verdict=VerdictType.SANITIZED,
            http_status=200,
            scan_duration_ms=scan_ms,
            original_content_length=metrics.total_original_length,
            sanitized_content_length=metrics.total_sanitized_length,
            track2_cache_hit=any(v.cache_hit for v in verdicts.values()),
            scan_verdicts=[verdicts[i] for i in sorted(verdicts)],
        )

    # ------------------------------------------------------------------
    # Post-Call Logging Hooks (Track 4 Integration)
    # ------------------------------------------------------------------

    async def async_log_success_event(
        self, kwargs: dict, response_obj: Any, start_time: float, end_time: float, **extra_kwargs: Any
    ) -> None:
        """Log successful (HTTP 200) completions for Track 4 ingestion."""
        await logger.ainfo(
            "upstream_call_success",
            call_type=kwargs.get("call_type"),
            model=kwargs.get("model"),
            duration_s=end_time - start_time,
        )

    async def async_log_failure_event(
        self, kwargs: dict, response_obj: Any, start_time: float, end_time: float, **extra_kwargs: Any
    ) -> None:
        """Log failed/blocked calls for Track 4 ingestion."""
        exception = kwargs.get("exception")
        await logger.awarning(
            "gateway_error",
            pass_number=kwargs.get("litellm_params", {}).get("metadata", {}).get("pass_number", 0),
            payload_id=kwargs.get("litellm_params", {}).get("metadata", {}).get("payload_id", "UNKNOWN"),
            status=getattr(exception, "status_code", 500),
            error=str(exception),
        )


# ======================================================================
# Private Helpers
# ======================================================================

async def _scan_with_timeout(
    content: str,
    ledger: CapabilityLedger,
    session_id: str,
) -> ScanVerdict:
    """
    Call Track 2 semantic_scan with asyncio.timeout and concurrency throttle.

    Handles edge cases:
        §10.3 — TimeoutError → fail-secure (ScanTimeoutException → 403)
        §10.4 — ValidationError → fail-secure (SchemaViolationException → 403)
        §11  — Semaphore limits concurrent Qwen inference to prevent overload
    """
    if not _settings:
        raise RuntimeError(
            "CRITICAL: Track 1 router called before configure() was run. "
            "Cannot safely default timeout budget without settings."
        )
    timeout_s: float = _settings.track2_scan_timeout_seconds
    # Queue wait is measured separately. The timeout still starts only
    # after the slot is acquired (unchanged; finding B4).
    wait_start: float = time.monotonic()
    t1_queue_wait_ms: Optional[float] = None
    try:
        async with _scan_semaphore:
            t1_queue_wait_ms = (time.monotonic() - wait_start) * 1000
            async with asyncio.timeout(timeout_s):
                result = await _track2_scan(content=content, ledger=ledger)
    except asyncio.TimeoutError:
        await logger.acritical(
            "track2_scan_timeout",
            session_id=session_id,
            timeout_seconds=timeout_s,
            t1_queue_wait_ms=t1_queue_wait_ms,
        )
        timeout_exc = ScanTimeoutException(session_id=session_id)
        timeout_exc.t1_queue_wait_ms = t1_queue_wait_ms
        raise timeout_exc
    except ValidationError as exc:
        await logger.acritical(
            "track2_schema_violation",
            session_id=session_id,
            raw_error=str(exc),
        )
        schema_exc = SchemaViolationException(session_id=session_id)
        schema_exc.t1_queue_wait_ms = t1_queue_wait_ms
        raise schema_exc
    except Exception as exc:
        await logger.acritical(
            "track2_unexpected_error",
            session_id=session_id,
            error=str(exc),
        )
        unexpected_exc = SchemaViolationException(
            detail=f"UNEXPECTED_ERROR: {exc}",
            session_id=session_id,
        )
        unexpected_exc.t1_queue_wait_ms = t1_queue_wait_ms
        raise unexpected_exc

    # Validate the returned object is a proper ScanVerdict
    if not isinstance(result, ScanVerdict):
        try:
            result = ScanVerdict(**result) if isinstance(result, dict) else result
        except (ValidationError, TypeError) as exc:
            await logger.acritical(
                "track2_response_invalid",
                session_id=session_id,
                raw_error=str(exc),
            )
            invalid_exc = SchemaViolationException(session_id=session_id)
            invalid_exc.t1_queue_wait_ms = t1_queue_wait_ms
            raise invalid_exc

    # Type-safe: attach the wait only to a real ScanVerdict. Any other
    # object is returned unchanged, so telemetry can never alter the
    # verdict path (finding B9, third shape).
    if isinstance(result, ScanVerdict):
        return result.model_copy(update={"t1_queue_wait_ms": t1_queue_wait_ms})
    return result


def _total_inference_ms(verdict: ScanVerdict) -> Optional[float]:
    """Chunk + final-pass LLM time reported by Track 2, or None if absent."""
    parts = [
        getattr(verdict, "track2_chunk_inference_ms", None),
        getattr(verdict, "track2_final_pass_inference_ms", None),
    ]
    reported = [p for p in parts if p is not None]
    return sum(reported) if reported else None


async def _emit_firewall_event(
    session_id: str,
    execution_path: ExecutionPath,
    verdict: VerdictType,
    http_status: int,
    threat_category: Optional[str] = None,
    reason: Optional[str] = None,
    scan_duration_ms: float = 0.0,
    original_content_length: Optional[int] = None,
    sanitized_content_length: Optional[int] = None,
    track2_cache_hit: Optional[bool] = None,
    scan_verdicts: Optional[List[ScanVerdict]] = None,
    t1_queue_wait_ms: Optional[float] = None,
) -> None:
    """Build a FirewallEvent and emit via the configured emitter.

    ``scan_verdicts`` fills the per-scan telemetry lists (join keys and
    timings). ``t1_queue_wait_ms`` is used only when there is no verdict,
    e.g. an ingress scan that timed out.
    """
    # getattr throughout: telemetry must never break the block path, even
    # for verdict objects that lack these fields (finding B9).
    verdicts: List[ScanVerdict] = scan_verdicts or []
    t1_waits: List[Optional[float]] = [
        getattr(v, "t1_queue_wait_ms", None) for v in verdicts
    ]
    if not verdicts and t1_queue_wait_ms is not None:
        t1_waits = [t1_queue_wait_ms]
    event = FirewallEvent(
        track2_request_ids=[getattr(v, "track2_request_id", None) for v in verdicts],
        track2_scan_latency_ms=[
            getattr(v, "track2_scan_latency_ms", None) for v in verdicts
        ],
        track2_chunks_analysed=[getattr(v, "chunks_analyzed", None) for v in verdicts],
        track2_queue_wait_ms=[
            getattr(v, "track2_queue_wait_ms", None) for v in verdicts
        ],
        track2_inference_ms=[_total_inference_ms(v) for v in verdicts],
        t1_queue_wait_ms=t1_waits,
        session_id=session_id,
        execution_path=execution_path.value,
        verdict=verdict.value,
        http_status=http_status,
        threat_category=threat_category,
        reason=reason,
        scan_duration_ms=scan_duration_ms,
        original_content_length=original_content_length,
        sanitized_content_length=sanitized_content_length,
        track2_cache_hit=track2_cache_hit,
    )
    if _emit_event is not None:
        try:
            await _emit_event(event)
        except Exception as exc:
            await logger.aerror(
                "firewall_event_emission_failed",
                event_id=event.event_id,
                error=str(exc),
            )
    else:
        await logger.awarning(
            "firewall_event_emitter_not_configured",
            event_id=event.event_id,
            reason="_emit_event is None — event dropped",
        )
