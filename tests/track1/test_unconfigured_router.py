"""
§4.2.1 (latency plan v2) — Finding E regression test.

Calling the router's scan path without configure() must raise loudly,
never silently fall back to a default timeout budget.
"""

import time
from typing import Any

import pytest

from agentic_firewall.track1 import router
from agentic_firewall.track1.models import CapabilityLedger


@pytest.fixture
def unconfigured_router(monkeypatch: Any) -> list:
    """Force _settings to None; record any call that reaches Track 2."""
    scan_calls: list = []

    async def recording_scan(content: str, ledger: CapabilityLedger) -> Any:
        scan_calls.append(content)
        raise AssertionError("Track 2 must not be reached without settings")

    async def mock_get_ledger(session_id: str) -> CapabilityLedger:
        return CapabilityLedger(session_id=session_id)

    monkeypatch.setattr(router, "_settings", None)
    monkeypatch.setattr(router, "_track2_scan", recording_scan)
    monkeypatch.setattr(router, "_track3_get_ledger", mock_get_ledger)
    return scan_calls


@pytest.mark.asyncio
async def test_scan_with_timeout_raises_without_configure(unconfigured_router):
    with pytest.raises(RuntimeError, match="before configure"):
        await router._scan_with_timeout(
            "tool output", CapabilityLedger(session_id="s"), "s"
        )
    assert unconfigured_router == []


@pytest.mark.asyncio
async def test_egress_scan_raises_without_configure(unconfigured_router, monkeypatch):
    # Stub the inner guard's function so this test exercises only the
    # egress-path guard. _process_msg catches Exception, so the stub's
    # raise alone would be swallowed — the recorded calls are the check.
    inner_calls: list = []

    async def stub_scan_with_timeout(*args: Any, **kwargs: Any) -> Any:
        inner_calls.append(args)
        raise AssertionError("_scan_with_timeout must not be reached")

    monkeypatch.setattr(router, "_scan_with_timeout", stub_scan_with_timeout)

    messages = [{"role": "tool", "content": "tool output", "tool_call_id": "c0"}]
    with pytest.raises(RuntimeError, match="before configure"):
        await router.AgenticFirewall()._handle_egress_scan(
            data={}, messages=messages, session_id="s", start_time=time.monotonic()
        )
    assert inner_calls == []
    assert unconfigured_router == []
