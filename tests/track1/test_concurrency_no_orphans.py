import asyncio
import time
from typing import Any, Dict, List

import pytest
from pydantic import BaseModel

from agentic_firewall.track1 import router
from agentic_firewall.track1.exceptions import FirewallBlockException
from agentic_firewall.track1.models import CapabilityLedger, ScanVerdict
from agentic_firewall.track2.config import Track2Settings

class MockVerdict(BaseModel):
    is_malicious: bool
    confidence_score: float = 1.0
    reason: str = "Test"
    sanitized_summary: str = "Test"
    chunks_analyzed: int = 1
    cache_hit: bool = False
    threat_category: str = "TEST"

@pytest.mark.asyncio
async def test_concurrency_no_orphans(monkeypatch: Any):
    # 1. Assert max_concurrent_chunks == 2 in Track2Settings
    settings = Track2Settings()
    assert settings.max_concurrent_chunks == 2, f"Expected 2, got {settings.max_concurrent_chunks}"

    # 2. Mock _track2_scan to simulate inference latency and track invocations
    invocations = 0

    async def mock_track2_scan(content: str, ledger: CapabilityLedger) -> MockVerdict:
        nonlocal invocations
        invocations += 1
        # The first tool message is malicious, others are benign
        if content == "tool_0":
            await asyncio.sleep(0.1)  # Faster to trigger fail-fast quickly
            return MockVerdict(is_malicious=True)
        else:
            await asyncio.sleep(0.5)  # Slower so they stay in flight
            return MockVerdict(is_malicious=False)

    # 3. Configure the router with mocked dependencies
    class MockSettings:
        track2_scan_timeout_seconds: float = 300.0
        max_tool_content_length: int = 300000

    async def mock_build_ledger(session_id: str, user_content: str):
        return CapabilityLedger(session_id=session_id)

    async def mock_get_ledger(session_id: str):
        return CapabilityLedger(session_id=session_id)
        
    async def mock_emit_event(*args, **kwargs):
        pass

    router.configure(
        redis_client=None,
        http_client=None,
        settings=MockSettings(),
        track2_scan=mock_track2_scan,
        track3_build_ledger=mock_build_ledger,
        track3_get_ledger=mock_get_ledger,
        track3_regex_scan=None,
        emit_event=mock_emit_event,
    )

    # 4. Create a payload with 6 tool messages
    messages = [
        {"role": "tool", "content": f"tool_{i}", "tool_call_id": f"call_{i}"}
        for i in range(6)
    ]

    # 5. Execute _handle_egress_scan
    # Must instantiate the custom logger class
    firewall = router.AgenticFirewall()
    
    try:
        await firewall._handle_egress_scan(
            data={},
            messages=messages,
            session_id="test_session",
            start_time=time.monotonic()
        )
        pytest.fail("Expected FirewallBlockException to be raised")
    except FirewallBlockException:
        pass  # Expected behavior

    # 6. Assertions
    assert invocations == 2, f"Expected 2 invocations (bounded), got {invocations}"
