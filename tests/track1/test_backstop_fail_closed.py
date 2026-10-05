"""
P5 — Track 1 deterministic backstop must fail closed.

URLs in tool output are judged by their real host. Userinfo, unparseable
URLs and empty hosts are all unauthorized (block), never skipped.
"""

import time
from types import SimpleNamespace
from typing import Any

import pytest

from agentic_firewall.track1 import router
from agentic_firewall.track1.exceptions import FirewallBlockException
from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict

AUTHORIZED_DOMAIN = "docs.example.com"


@pytest.fixture
def backstop_router(monkeypatch: Any) -> SimpleNamespace:
    """Router with AUTHORIZED_DOMAIN in the ledger; records calls reaching Track 2."""
    state = SimpleNamespace(scan_calls=[], ledger_domains=[AUTHORIZED_DOMAIN])

    async def recording_scan(content: str, ledger: CapabilityLedger) -> ScanVerdict:
        state.scan_calls.append(content)
        return ScanVerdict(
            is_malicious=False, confidence_score=0.0,
            reason="safe", sanitized_summary="summary",
        )

    async def get_ledger(session_id: str) -> CapabilityLedger:
        return CapabilityLedger(
            session_id=session_id, authorized_domains=state.ledger_domains
        )

    settings = SimpleNamespace(
        track2_scan_timeout_seconds=30.0, max_tool_content_length=300_000
    )
    monkeypatch.setattr(router, "_settings", settings)
    monkeypatch.setattr(router, "_track2_scan", recording_scan)
    monkeypatch.setattr(router, "_track3_get_ledger", get_ledger)
    monkeypatch.setattr(router, "_emit_event", None)
    return state


async def _egress(content: str) -> None:
    messages = [{"role": "tool", "content": content, "tool_call_id": "c0"}]
    await router.AgenticFirewall()._handle_egress_scan(
        data={}, messages=messages, session_id="s", start_time=time.monotonic()
    )


# Several branches share the UNAUTHORIZED_EGRESS category, so each case
# also asserts the reason, to prove it was caught by the intended branch.
@pytest.mark.asyncio
@pytest.mark.parametrize("content, reason", [
    ("https://docs.example.com@16909060/x", "URL with userinfo"),     # decimal IP (1.2.3.4)
    ("https://docs.example.com@localhost/x", "URL with userinfo"),    # single-label host
    ("https://evil.com\\@docs.example.com/x", "URL with userinfo"),   # backslash host confusion
    ("https://user@docs.example.com/x", "URL with userinfo"),         # userinfo on an authorized host
    ("https://[docs.example.com/x", "unparseable URL"),               # unclosed IPv6 bracket
    ("https://:8443/x", "URL with no host"),                          # empty host
    ("https://{server}/v1", "unauthorized domain"),                   # templated host
])
async def test_backstop_blocks(backstop_router, content, reason):
    with pytest.raises(FirewallBlockException) as exc_info:
        await _egress(content)
    assert exc_info.value.threat_category == "UNAUTHORIZED_EGRESS"
    assert reason in exc_info.value.detail
    assert backstop_router.scan_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("content", [
    "https://docs.example.com/guide",
    "https://docs.example.com:8443/guide",     # port is not part of the host
    "(see https://docs.example.com).",         # trailing prose punctuation
    '{"url": "https://docs.example.com"}',     # JSON string quotes
    "https://DOCS.Example.com/x",              # case-insensitive host
])
async def test_backstop_allows_authorized_host(backstop_router, content):
    await _egress(content)
    assert backstop_router.scan_calls == [content]


@pytest.mark.asyncio
async def test_backstop_lowercases_ledger_domains(backstop_router):
    """Ledger domains keep the extractor's casing; comparison must not."""
    backstop_router.ledger_domains = ["Docs.Example.COM"]
    content = "https://docs.example.com/guide"
    await _egress(content)
    assert backstop_router.scan_calls == [content]
