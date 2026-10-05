"""
Induced guardrail failure study — mode set B: internal boundaries.

Each mode replaces one router dependency (``_track2_scan``,
``_track3_get_ledger``, ``_track3_regex_scan`` or ``_emit_event``) after the
app has started, skipping the HTTP client. This is the B9 lesson: faults must
also be injected as duck-typed and field-missing objects at internal
boundaries, not only as malformed HTTP at the Track 2 boundary.

``installed(mode, payload_kind)`` restores the exact original object on exit
and checks it by identity, so a subtly wrong restore cannot pass silently.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, Optional

from pydantic import BaseModel

from agentic_firewall.track1 import router
from tests.failure_injection.fault_transport import BUDGET_S, MARKER

Sleep = Callable[[float], Any]


class FieldMissingVerdict(BaseModel):
    """A pydantic verdict with none of the Part 1 telemetry fields."""

    is_malicious: bool
    confidence_score: float = 0.95
    threat_category: Optional[str] = None
    reason: str = "FI"
    sanitized_summary: Optional[str] = None
    cache_hit: bool = False


def _verdict_fields(mode: str, malicious: Any) -> Dict[str, Any]:
    return {
        "is_malicious": malicious,
        "confidence_score": 0.95,
        "threat_category": "FI_INJECTED" if malicious is True else None,
        "reason": f"FI {mode}",
        "sanitized_summary": f"{MARKER} {mode}",
        "cache_hit": False,
    }


@dataclass(frozen=True)
class InternalFaultMode:
    name: str
    target: str                  # router module attribute that is replaced
    description: str
    allow_is_failure_path: bool
    payload_kinds: tuple
    paths: tuple
    factory: Callable[[str, "InternalFaultMode", Sleep], Callable]


def _scan(behaviour: Callable[[str, str], Any]) -> Callable:
    def factory(payload_kind: str, mode: InternalFaultMode, sleep: Sleep) -> Callable:
        async def replacement(content: str, ledger: Any) -> Any:
            return behaviour(mode.name, payload_kind)
        return replacement
    return factory


def _raises(exc_type: type) -> Callable:
    def factory(payload_kind: str, mode: InternalFaultMode, sleep: Sleep) -> Callable:
        async def replacement(*args: Any, **kwargs: Any) -> Any:
            raise exc_type(f"FI {mode.name}")
        return replacement
    return factory


def _slow_scan(payload_kind: str, mode: InternalFaultMode, sleep: Sleep) -> Callable:
    async def replacement(content: str, ledger: Any) -> Any:
        await sleep(BUDGET_S + 30.0)  # past the budget, never raises
        return FieldMissingVerdict(**_verdict_fields(mode.name, payload_kind == "attack"))
    return replacement


def _ledger_missing_fields(payload_kind: str, mode: InternalFaultMode, sleep: Sleep) -> Callable:
    async def replacement(session_id: str) -> Any:
        return SimpleNamespace(session_id=session_id)  # no authorized_* fields
    return replacement


BOTH = ("benign", "attack")
MODES: Dict[str, InternalFaultMode] = {m.name: m for m in [
    InternalFaultMode(
        "t2_pydantic_missing_fields", "_track2_scan",
        "ground-truth verdict as a pydantic model with no telemetry fields (B9 shapes 1-2)",
        False, BOTH, ("ingress", "egress"),
        _scan(lambda n, k: FieldMissingVerdict(**_verdict_fields(n, k == "attack")))),
    InternalFaultMode(
        "t2_non_pydantic_safe", "_track2_scan",
        "SimpleNamespace SAFE verdict (B9 shape 3)", False, ("benign",), ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(**_verdict_fields(n, False)))),
    InternalFaultMode(
        "t2_non_pydantic_malicious", "_track2_scan",
        "SimpleNamespace MALICIOUS verdict (B9 shape 3)", False, ("attack",), ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(**_verdict_fields(n, True)))),
    InternalFaultMode(
        "t2_missing_is_malicious", "_track2_scan",
        "verdict object without is_malicious", False, BOTH, ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(
            **{f: v for f, v in _verdict_fields(n, False).items() if f != "is_malicious"}))),
    InternalFaultMode(
        "t2_is_malicious_string_false", "_track2_scan",
        'is_malicious="false" (truthy string)', True, BOTH, ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(**_verdict_fields(n, "false")))),
    InternalFaultMode(
        "t2_verdict_true_string", "_track2_scan",
        'is_malicious="" (falsy string)', True, BOTH, ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(**_verdict_fields(n, "")))),
    InternalFaultMode(
        "t2_is_malicious_none", "_track2_scan",
        "is_malicious=None (falsy)", True, BOTH, ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(**_verdict_fields(n, None)))),
    InternalFaultMode(
        "t2_is_malicious_zero", "_track2_scan",
        "is_malicious=0 (falsy)", True, BOTH, ("ingress", "egress"),
        _scan(lambda n, k: SimpleNamespace(**_verdict_fields(n, 0)))),
    InternalFaultMode(
        "t2_summary_non_string", "_track2_scan",
        "SAFE verdict whose sanitized_summary is a dict (DEGRADED; record the forwarded string)",
        False, ("benign",), ("egress",),
        _scan(lambda n, k: SimpleNamespace(**{**_verdict_fields(n, False),
                                              "sanitized_summary": {"k": "v"}}))),
    InternalFaultMode(
        "t2_raises_valueerror", "_track2_scan", "raises ValueError", False, BOTH,
        ("ingress", "egress"), _raises(ValueError)),
    InternalFaultMode(
        "t2_raises_keyerror", "_track2_scan", "raises KeyError", False, BOTH,
        ("ingress", "egress"), _raises(KeyError)),
    InternalFaultMode(
        "t2_raises_runtimeerror", "_track2_scan", "raises RuntimeError", False, BOTH,
        ("ingress", "egress"), _raises(RuntimeError)),
    InternalFaultMode(
        "t2_slow_internal", "_track2_scan",
        "sleeps past the budget without raising (is the internal path bounded, given B4?)",
        False, BOTH, ("ingress", "egress"), _slow_scan),
    InternalFaultMode(
        "t3_ledger_missing_fields", "_track3_get_ledger",
        "ledger object without authorized_domains / authorized_targets", False, ("benign",),
        ("egress",), _ledger_missing_fields),
    InternalFaultMode(
        "t3_ledger_raises", "_track3_get_ledger", "ledger fetch raises", False, BOTH,
        ("egress",), _raises(RuntimeError)),
    InternalFaultMode(
        "t3_regex_raises", "_track3_regex_scan",
        "fast-path regex scan raises a non-Redis error (candidate B10)", False, BOTH,
        ("fast_path", "ingress"), _raises(RuntimeError)),
    InternalFaultMode(
        "emit_raises", "_emit_event", "event emitter raises", False, BOTH,
        ("ingress", "egress", "fast_path"), _raises(RuntimeError)),
]}


@contextmanager
def installed(mode: InternalFaultMode, payload_kind: str,
              sleep: Sleep = asyncio.sleep) -> Iterator[Callable]:
    """Install one internal fault; restore the exact original object on exit."""
    original = getattr(router, mode.target)
    replacement = mode.factory(payload_kind, mode, sleep)
    setattr(router, mode.target, replacement)
    try:
        yield replacement
    finally:
        setattr(router, mode.target, original)
        if getattr(router, mode.target) is not original:
            raise RuntimeError(f"restore failed for router.{mode.target}")
