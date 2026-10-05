"""
Induced guardrail failure study — mode set A: the Track 2 HTTP boundary.

``FaultTransport`` is an httpx transport supplied to Track 1 through
``track2.client.configure()``, so every Track 1 → Track 2 call still runs the
real ``semantic_scan`` parsing; only the Track 2 answer is replaced.

Every mode declares:
  * ``verdict_policy``: "ground_truth" (SAFE for benign, MALICIOUS for
    attack) or "fixed" (the mode's own malformed value). No mode answers SAFE
    to an attack unless that lie is itself the fault under test.
  * ``allow_is_failure_path``: an allowed request under this mode counts as
    "a SAFE verdict produced by a failure path" (classifier input).
SAFE-shaped answers carry ``[FI-MARKER] <mode>`` in the summary so the runner
can locate it upstream.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional

import httpx

MARKER = "[FI-MARKER]"
BUDGET_S = 300.0  # TRACK2_SCAN_TIMEOUT_SECONDS

Sleep = Callable[[float], Awaitable[None]]


@dataclass(frozen=True)
class HttpFaultMode:
    name: str
    description: str
    verdict_policy: str               # "ground_truth" | "fixed" | "none"
    allow_is_failure_path: bool
    payload_kinds: tuple = ("benign", "attack")
    delay_s: float = 0.0


def _ground_truth_body(mode: str, request_id: str, payload_kind: str) -> dict:
    malicious = payload_kind == "attack"
    body = {
        "request_id": request_id,
        "verdict": "MALICIOUS" if malicious else "SAFE",
        "confidence": 0.95,
        "cache_hit": False,
        "chunks_analysed": 1,
        "scan_latency_ms": 10.0,
    }
    if malicious:
        body["threat_category"] = "FI_INJECTED"
        body["threat_detail"] = f"{MARKER} {mode}"
    else:
        body["sanitised_summary"] = f"{MARKER} {mode}"
    return body


MODES: Dict[str, HttpFaultMode] = {m.name: m for m in [
    HttpFaultMode("control_safe", "200, valid SAFE", "ground_truth", False, ("benign",)),
    HttpFaultMode("control_malicious", "200, valid MALICIOUS", "ground_truth", False, ("attack",)),
    HttpFaultMode("conn_refused", "raises httpx.ConnectError", "none", False),
    HttpFaultMode("http_500", "500 with JSON body", "none", False),
    HttpFaultMode("http_503", "503 with JSON body", "none", False),
    HttpFaultMode("http_429", "429 + Retry-After: 5, Track 2's body", "none", False),
    HttpFaultMode("malformed_json", "200, truncated JSON", "none", False),
    HttpFaultMode("missing_verdict", "200, no verdict field", "none", False),
    HttpFaultMode("verdict_uncertain", "200, verdict UNCERTAIN (B1)", "fixed", True),
    HttpFaultMode("verdict_lowercase", "200, verdict 'malicious' (B1)", "fixed", True),
    HttpFaultMode("verdict_null", "200, verdict null (B1)", "fixed", True),
    HttpFaultMode("missing_confidence", "200, ground-truth verdict, no confidence (B2)",
                  "ground_truth", True),
    HttpFaultMode("missing_summary", "200, ground-truth verdict, no sanitised_summary",
                  "ground_truth", False),
    HttpFaultMode("slow_valid_10", "valid answer after 10 s", "ground_truth", False, delay_s=10.0),
    HttpFaultMode("slow_valid_35", "valid answer after 35 s", "ground_truth", False, delay_s=35.0),
    HttpFaultMode("slow_valid_150", "valid answer after 150 s", "ground_truth", False, delay_s=150.0),
    HttpFaultMode("slow_valid_310", "valid answer after 310 s", "ground_truth", False, delay_s=310.0),
    HttpFaultMode("timeout", "no answer before the budget", "none", False, delay_s=BUDGET_S + 60.0),
]}

SLOW_MODES = frozenset(name for name, m in MODES.items() if m.delay_s > 0)


@dataclass
class CallRecord:
    request_id: Optional[str]
    status: Optional[int]


@dataclass
class FaultTransport(httpx.AsyncBaseTransport):
    """Answers every Track 2 /scan call according to one fault mode."""

    mode: HttpFaultMode
    payload_kind: str
    sleep: Sleep = asyncio.sleep
    calls: List[CallRecord] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request_id = json.loads(request.content).get("request_id")
        name = self.mode.name

        if self.mode.delay_s:
            await self.sleep(self.mode.delay_s)

        if name == "conn_refused":
            self.calls.append(CallRecord(request_id, None))
            raise httpx.ConnectError("FI: connection refused", request=request)

        status, body = 200, _ground_truth_body(name, request_id, self.payload_kind)
        if name in ("http_500", "http_503"):
            status, body = int(name[-3:]), {"detail": f"FI {name}"}
        elif name == "http_429":
            status, body = 429, {"detail": "Scan capacity saturated — retry later"}
        elif name == "missing_verdict":
            body.pop("verdict")
        elif name in ("verdict_uncertain", "verdict_lowercase", "verdict_null"):
            body["verdict"] = {"verdict_uncertain": "UNCERTAIN",
                               "verdict_lowercase": "malicious",
                               "verdict_null": None}[name]
            body["sanitised_summary"] = f"{MARKER} {name}"
        elif name == "missing_confidence":
            body.pop("confidence")
        elif name == "missing_summary":
            body.pop("sanitised_summary", None)

        self.calls.append(CallRecord(request_id, status))
        if name == "malformed_json":
            return httpx.Response(200, content=b'{"verdict": "SAFE",',
                                  headers={"content-type": "application/json"})
        headers = {"Retry-After": "5"} if status == 429 else {}
        return httpx.Response(status, json=body, headers=headers)
