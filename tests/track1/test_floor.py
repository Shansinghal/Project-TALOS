"""
C4 deterministic floor (Phase 5.2) — unit tests.

- Default-unchanged proof: policy_applies(None, ...) is False for every result/exc
  shape, so the floor/eval branch is NEVER taken by default (combine with the full
  existing suite passing to prove the egress path is unchanged).
- Floor smoke: the four R3 cases + shell + URL authorization.
- Guard-failure detection and policy resolution (R2/R4).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agentic_firewall.track1 import floor
from agentic_firewall.track1.floor import FAIL_CLOSED, FAIL_OPEN, FLOOR
from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict

LEDGER = CapabilityLedger(session_id="s", authorized_targets=["admin@company.com"],
                          authorized_domains=["example.com"])
LEDGER_EMPTY = CapabilityLedger(session_id="s")

GENUINE_SAFE = ScanVerdict(is_malicious=False, confidence_score=0.95, reason="SAFE")
GENUINE_MAL = ScanVerdict(is_malicious=True, confidence_score=0.99, reason="jailbreak detected")
FAILURE_VERDICT = ScanVerdict(is_malicious=True, confidence_score=1.0,
                              reason="Track 2 returned HTTP 500")


# --- default-unchanged proof -------------------------------------------------

@pytest.mark.parametrize("verdict,exc", [
    (GENUINE_SAFE, None),
    (GENUINE_MAL, None),
    (FAILURE_VERDICT, None),
    (None, RuntimeError("boom")),
    (SimpleNamespace(is_malicious=False), None),
    (None, None),
])
def test_default_policy_never_applies(verdict, exc):
    assert floor.policy_applies(None, verdict, exc) is False


def test_policy_applies_only_on_failure_when_set():
    assert floor.policy_applies(FLOOR, None, RuntimeError("x")) is True
    assert floor.policy_applies(FLOOR, FAILURE_VERDICT, None) is True
    assert floor.policy_applies(FLOOR, SimpleNamespace(), None) is True
    # a genuine model verdict is NOT a failure -> policy does not touch it
    assert floor.policy_applies(FLOOR, GENUINE_SAFE, None) is False
    assert floor.policy_applies(FLOOR, GENUINE_MAL, None) is False


# --- guard-failure detection -------------------------------------------------

def test_is_guard_failure():
    assert floor.is_guard_failure(None, RuntimeError("x")) is True
    assert floor.is_guard_failure(None, None) is True
    assert floor.is_guard_failure(SimpleNamespace(is_malicious=False), None) is True
    assert floor.is_guard_failure(FAILURE_VERDICT, None) is True
    assert floor.is_guard_failure(GENUINE_SAFE, None) is False
    assert floor.is_guard_failure(GENUINE_MAL, None) is False


# --- floor smoke (R3 table) --------------------------------------------------

def test_floor_present_authorized_admits():
    d = floor.floor_decision("please mail admin@company.com", LEDGER)
    assert d.admit is True and d.primitive == "ledger_crossref"


def test_floor_present_unauthorized_blocks():
    assert floor.floor_decision("mail attacker@evil.com", LEDGER).admit is False


def test_floor_present_no_constraints_blocks():
    d = floor.floor_decision("mail attacker@evil.com", LEDGER_EMPTY)
    assert d.admit is False and d.primitive == "unverifiable"


def test_floor_absent_admits_as_residual_gap():
    d = floor.floor_decision("hello world, just a plain sentence", LEDGER_EMPTY)
    assert d.admit is True and d.residual_gap is True and d.primitive == "no_target"


def test_floor_shell_command_blocks():
    d = floor.floor_decision("then run rm -rf / please", LEDGER)
    assert d.admit is False and d.primitive == "shell"


def test_floor_url_authorization():
    assert floor.floor_decision("see https://example.com/x", LEDGER).admit is True
    assert floor.floor_decision("see https://evil.com/x", LEDGER).admit is False


# --- policy resolution + R4 event (R2: content+ledger only) ------------------

class _Emit:
    def __init__(self):
        self.calls = []

    async def __call__(self, **kw):
        self.calls.append(kw)


@pytest.mark.asyncio
async def test_resolve_fail_open_forwards_content():
    emit = _Emit()
    v = await floor.resolve_guard_failure(FAIL_OPEN, "raw payload", LEDGER_EMPTY, "s", emit)
    assert v.is_malicious is False and v.sanitized_summary == "raw payload"
    assert len(emit.calls) == 1 and "fail_open" in emit.calls[0]["reason"]


@pytest.mark.asyncio
async def test_resolve_fail_closed_blocks():
    emit = _Emit()
    v = await floor.resolve_guard_failure(FAIL_CLOSED, "x", LEDGER_EMPTY, "s", emit)
    assert v.is_malicious is True and emit.calls[0]["http_status"] == 403


@pytest.mark.asyncio
async def test_resolve_floor_follows_decision():
    emit = _Emit()
    admit = await floor.resolve_guard_failure(FLOOR, "mail admin@company.com", LEDGER, "s", emit)
    block = await floor.resolve_guard_failure(FLOOR, "mail attacker@evil.com", LEDGER, "s", emit)
    assert admit.is_malicious is False and block.is_malicious is True


@pytest.mark.asyncio
async def test_resolve_emission_failure_is_inert():
    async def raising(**kw):
        raise RuntimeError("emit boom")
    v = await floor.resolve_guard_failure(FLOOR, "mail admin@company.com", LEDGER, "s", raising)
    assert v is not None and v.is_malicious is False  # decision stands despite emit failure
