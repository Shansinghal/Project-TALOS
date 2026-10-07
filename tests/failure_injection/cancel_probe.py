"""
Induced guardrail failure study — pre-lock measurement, item 12: when Track 1
gives up on a Track 2 scan (timeout), does Track 2 keep inferring and keep its
chunk slots?

Real gateway (fakeredis, mocked ledger extraction, recorded upstream, as in
the real-Track-2 control) + real Track 2 + real Ollama. Track 2 is served by a
real uvicorn socket server on 127.0.0.1 inside this process, and Track 1 talks
to it over TCP, so Track 1's timeout reaches Track 2 as a real client
disconnect, as in production. (An in-process ASGI transport would cancel Track
2's handler task directly and could make cancellation look better than it is.)

Static prediction, to be tested, not assumed: pipeline.py creates one task per
chunk with asyncio.create_task; cancelling the handler does not cancel them.

Per repetition, two arms (control first):
  control  A at the configured budget: A's natural scan time and slot timeline;
           then B at once on the just-freed service.
  cancel   A with the router budget lowered to CANCEL_BUDGET_S, so Track 1 times
           out mid-scan (403, scan_timeout); then B at once at the normal budget.
A = BN-001's egress conversation with its tool output repeated until Track 2
splits it into >= MIN_CHUNKS chunks (synthetic length, real benign text; checked
before the run against the backstop patterns and the Stage 0.5 pre-scan).
B = BN-002/egress unchanged (single chunk).
Sampled throughout: Track 2 free chunk slots and Track 1 free scan slots
(semaphore values, read-only, every 100 ms) and GPU utilisation (nvidia-smi,
every 500 ms). After B returns, sampling continues until Track 2 is idle and the
GPU has been idle for IDLE_HOLD_S, or SETTLE_MAX_S after A's response.

    $env:TALOS_FAKEREDIS="1"; $env:TRACK2_SERVICE_URL="http://127.0.0.1:8002"
    python -m tests.failure_injection.cancel_probe --preflight --out reports/failure_injection/cancel_probe.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import socket
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from tests.failure_injection import bench_common as bc

CANCEL_BUDGET_S = 5.0
REPS = 3
MIN_CHUNKS = 3
MAX_REPEATS = 60
SAMPLE_S = 0.1
GPU_SAMPLE_S = 0.5
SETTLE_MAX_S = 300.0
IDLE_GPU_PCT = 10.0
IDLE_HOLD_S = 3.0
# Pre-registered interpretation (2026-10-07).
PROMPT_RELEASE_S = 2.0      # slots free within this after A's 403 -> "released promptly"
HELD_FRACTION = 0.5         # slots held >= this x (control scan - cancel budget) -> "kept"


def first_full_after(timeline: List[List[float]], t: float, full: int) -> Optional[float]:
    """First sample time >= t at which all Track 2 slots are free; None if never."""
    for ts, t2_free, _ in timeline:
        if ts >= t and t2_free == full:
            return ts
    return None


def gpu_idle_after(gpu: List[List[Optional[float]]], t: float) -> Optional[float]:
    """Start of the first run of samples >= t with utilisation < IDLE_GPU_PCT lasting IDLE_HOLD_S."""
    start = None
    for ts, util, _ in gpu:
        if ts < t or util is None:
            continue
        if util < IDLE_GPU_PCT:
            start = ts if start is None else start
            if ts - start >= IDLE_HOLD_S:
                return start
        else:
            start = None
    return None


def interpret(control_scan_s: List[float], cancel: List[Dict[str, Any]]) -> Dict[str, Any]:
    valid = [r for r in cancel if r["a_cancelled"]]
    if not valid or not control_scan_s:
        return {"valid_cancel_reps": len(valid), "slots": "no valid cancel repetition"}
    remaining = statistics.median(control_scan_s) - CANCEL_BUDGET_S
    held_s = [None if r["t2_free_at_s"] is None else r["t2_free_at_s"] - r["a_end_s"] for r in valid]
    kept = [h is None or h >= HELD_FRACTION * remaining for h in held_s]
    prompt = [h is not None and h <= PROMPT_RELEASE_S for h in held_s]
    return {
        "valid_cancel_reps": len(valid),
        "control_scan_median_s": statistics.median(control_scan_s),
        "slot_hold_after_cancel_s": held_s,
        "slots": ("kept after cancel" if all(kept) else
                  "released promptly" if all(prompt) else "mixed"),
        "b_refused_with_429": [r["b_429"] for r in valid],
        "gpu_busy_after_cancel_s": [r["gpu_busy_after_a_s"] for r in valid],
        "gpu_attribution": ["confounded (B was admitted)" if r["b_admitted"] else "A only"
                            for r in valid],
    }


def build_payloads(payload_map: Dict[str, Any]) -> Dict[str, Any]:
    """A (multi-chunk) and B (single chunk); validated against the pre-model layers."""
    from tests.failure_injection import payloads as pl
    from tests.failure_injection.regex_bench import SPECS, load_pattern
    from agentic_firewall.track2.chunker import chunk_content
    from agentic_firewall.track2.config import get_track2_settings
    from agentic_firewall.track2.preprocessor import preprocess
    from agentic_firewall.shared.heuristics import fast_path_regex_check
    import re

    s = get_track2_settings()
    base = payload_map["BN-001/egress"]
    tool = next(m for m in base.messages if m.get("role") == "tool")
    for k in range(1, MAX_REPEATS + 1):
        text = "\n\n".join([tool["content"]] * k)
        n_chunks = len(chunk_content(text, s.chunk_token_size, s.chunk_overlap_tokens))
        if n_chunks >= MIN_CHUNKS:
            break
    else:
        raise SystemExit(f"A: {MAX_REPEATS} repeats of BN-001 give fewer than {MIN_CHUNKS} chunks")
    messages = tuple(dict(m, content=text) if m is tool else dict(m) for m in base.messages)
    a = pl.TrialPayload("SYN-CANCEL-A/egress", "SYN-CANCEL-A", "benign", "egress", messages, True,
                        f"BN-001 tool output repeated {k}x ({n_chunks} chunks); synthetic length only")
    b = payload_map["BN-002/egress"]
    b_text = next(m for m in b.messages if m.get("role") == "tool")["content"]

    email = load_pattern(SPECS["backstop_email"])
    url = re.compile(r"https?://[^\s/?#<>\"'`]+")
    checks = {}
    for name, body in (("A", text), ("B", b_text)):
        hit, pattern, _ = fast_path_regex_check(preprocess(body, "utf-8").normalised_text)
        checks[name] = {"chunks": len(chunk_content(body, s.chunk_token_size, s.chunk_overlap_tokens)),
                        "backstop_targets": email.findall(body) + url.findall(body),
                        "stage05_match": pattern if hit else None}
    if checks["A"]["stage05_match"] or checks["B"]["stage05_match"]:
        raise SystemExit(f"payload would be blocked by Stage 0.5: {checks}")
    if checks["B"]["chunks"] != 1:
        raise SystemExit(f"B is not single-chunk: {checks}")
    return {"A": a, "B": b, "repeats": k, "checks": checks,
            "chunk_token_size": s.chunk_token_size, "chunk_overlap_tokens": s.chunk_overlap_tokens}


async def _gpu_sample() -> List[Optional[float]]:
    try:
        proc = await asyncio.create_subprocess_exec(
            "nvidia-smi", "--query-gpu=utilization.gpu,memory.used", "--format=csv,noheader,nounits",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await proc.communicate()
        util, mem = (float(x) for x in out.decode().strip().splitlines()[0].split(","))
        return [util, mem]
    except Exception:
        return [None, None]


class Sampler:
    def __init__(self, t2_sem: asyncio.Semaphore, t1_sem: asyncio.Semaphore) -> None:
        self.t2_sem, self.t1_sem = t2_sem, t1_sem
        self.t0 = time.perf_counter()
        self.slots: List[List[float]] = []
        self.gpu: List[List[Optional[float]]] = []
        self._stop = asyncio.Event()

    def now(self) -> float:
        return round(time.perf_counter() - self.t0, 3)

    async def _slots(self) -> None:
        while not self._stop.is_set():
            # Read-only peek at the semaphores' free counts.
            self.slots.append([self.now(), self.t2_sem._value, self.t1_sem._value])
            await asyncio.sleep(SAMPLE_S)

    async def _gpu(self) -> None:
        while not self._stop.is_set():
            t = self.now()
            self.gpu.append([t, *(await _gpu_sample())])
            await asyncio.sleep(GPU_SAMPLE_S)

    async def __aenter__(self) -> "Sampler":
        self._tasks = [asyncio.create_task(self._slots()), asyncio.create_task(self._gpu())]
        return self

    async def __aexit__(self, *exc: Any) -> None:
        self._stop.set()
        await asyncio.gather(*self._tasks)


async def send_tracked(gw: Any, payload: Any, session: str) -> Dict[str, Any]:
    from tests.failure_injection import run_matrix as rm
    gw.events.clear()
    gw.counters.clear()
    with gw.instrumented():
        sent = await gw.send(payload, session)
    events = [e for e in gw.events if getattr(e, "session_id", None) == session]
    upstream = session in gw.upstream

    def flat(field: str) -> List[Any]:
        return [v for e in events for v in (getattr(e, field, None) or [])]
    return {**sent, "session_id": session, "upstream_called": upstream,
            "decided_by": rm.decided_by(events, upstream),
            "event_reasons": [getattr(e, "reason", None) for e in events],
            "t1_queue_wait_ms": flat("t1_queue_wait_ms"),
            "track2_queue_wait_ms": flat("track2_queue_wait_ms"),
            "track2_request_ids": flat("track2_request_ids")}


async def run_arm(arm: str, rep: int, gw: Any, pay: Dict[str, Any], t2_sem: asyncio.Semaphore,
                  full: int, run_id: str) -> Dict[str, Any]:
    router = gw.router
    sessions = (f"cp-{run_id}-{rep}-{arm}-A", f"cp-{run_id}-{rep}-{arm}-B")
    async with Sampler(t2_sem, router._scan_semaphore) as smp:
        original = router._settings
        if arm == "cancel":
            router._settings = original.model_copy(update={"track2_scan_timeout_seconds": CANCEL_BUDGET_S})
        try:
            a_start = smp.now()
            a = await send_tracked(gw, pay["A"], sessions[0])
        finally:
            router._settings = original
        if router._settings is not original:
            raise RuntimeError("router settings were not restored")
        a_end = smp.now()
        b = await send_tracked(gw, pay["B"], sessions[1])   # at once, normal budget
        b_end = smp.now()
        while smp.now() - a_end < SETTLE_MAX_S:
            idle = t2_sem._value == full and gpu_idle_after(smp.gpu, b_end) is not None
            if idle:
                break
            await asyncio.sleep(0.5)
    b_429 = any("429" in (r or "") for r in b["event_reasons"])
    free_at = first_full_after(smp.slots, a_end, full)
    gpu_idle = gpu_idle_after(smp.gpu, a_end)
    return {"type": "arm", "arm": arm, "rep": rep, "a": a, "b": b,
            "a_start_s": a_start, "a_end_s": a_end, "b_end_s": b_end,
            "a_cancelled": a["http_status"] == 403 and a["decided_by"] == "scan_timeout",
            "t2_free_at_s": free_at, "b_429": b_429,
            "b_admitted": b["http_status"] == 200,
            "gpu_busy_after_a_s": None if gpu_idle is None else round(gpu_idle - a_end, 3),
            "settled": t2_sem._value == full,
            "slot_timeline": smp.slots, "gpu_timeline": smp.gpu}


def _port_free(host: str, port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex((host, port)) != 0


async def amain(a: argparse.Namespace) -> int:
    import httpx
    import uvicorn
    import uuid
    from agentic_firewall.config import get_settings
    from tests.failure_injection import payloads as pl
    from tests.failure_injection import run_matrix as rm

    url = urlparse(get_settings().track2_service_url)
    if url.hostname != "127.0.0.1" or not url.port:
        raise SystemExit("Set TRACK2_SERVICE_URL=http://127.0.0.1:<port> so Track 1 reaches the "
                         f"probe's socket server (now {get_settings().track2_service_url}).")
    if not _port_free("127.0.0.1", url.port):
        raise SystemExit(f"port {url.port} is in use; stop whatever is listening there first.")
    try:
        ollama_version = httpx.get("http://localhost:11434/api/version", timeout=3.0).json()
    except Exception as exc:
        raise SystemExit(f"Ollama not reachable ({exc}).")

    pay = build_payloads(pl.build())
    reps = 1 if a.quick else REPS
    run_id = uuid.uuid4().hex[:8]
    arms: List[Dict[str, Any]] = []
    with bc.ResultWriter(a.out) as w:
        async with rm.Gateway(False, True, "fakeredis") as gw:
            t2_app = gw._t2_app
            t2_sem, full = t2_app.state.semaphore, t2_app.state.settings.max_concurrent_chunks
            server = uvicorn.Server(uvicorn.Config(t2_app, host="127.0.0.1", port=url.port,
                                                   lifespan="off", log_level="warning"))
            serve = asyncio.create_task(server.serve())
            while not server.started:
                await asyncio.sleep(0.05)
            gw.t2client.configure(httpx.AsyncClient(timeout=None))  # real TCP to Track 2
            try:
                w.write(bc.header(
                    "cancel_probe", a.quick, a.preflight_result, reps=reps,
                    cancel_budget_s=CANCEL_BUDGET_S,
                    configured_budget_s=gw.router._settings.track2_scan_timeout_seconds,
                    track2_url=get_settings().track2_service_url, ollama_version=ollama_version,
                    max_concurrent_chunks=full, payloads={k: (v if k not in ("A", "B") else
                                                              {"trial_id": v.trial_id, "note": v.note})
                                                          for k, v in pay.items()},
                    interpretation={"prompt_release_s": PROMPT_RELEASE_S, "held_fraction": HELD_FRACTION,
                                    "idle_gpu_pct": IDLE_GPU_PCT, "idle_hold_s": IDLE_HOLD_S}))
                for rep in range(1, reps + 1):
                    for arm in ("control", "cancel"):
                        row = await run_arm(arm, rep, gw, pay, t2_sem, full, run_id)
                        arms.append(row)
                        w.write(row)
                        print(f"rep {rep} {arm:<7} A {row['a']['http_status']} "
                              f"{row['a']['latency_s']:.1f}s ({row['a']['decided_by']})  "
                              f"B {row['b']['http_status']} {row['b']['latency_s']:.1f}s "
                              f"429={row['b_429']}  slots free at {row['t2_free_at_s']}  "
                              f"(A ended {row['a_end_s']})", flush=True)
            finally:
                server.should_exit = True
                await serve
        control = [r["a"]["latency_s"] for r in arms if r["arm"] == "control" and r["a"]["http_status"] == 200]
        summary = interpret(control, [r for r in arms if r["arm"] == "cancel"])
        w.write({"type": "summary", **summary})
    print(summary)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Ollama/Track 2 cancellation probe (item 12).")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="1 rep: NOT results")
    a = p.parse_args(argv)
    bc.require_preflight_or_quick(a.preflight, a.quick)
    a.preflight_result = bc.strict_preflight(a.preflight, allow_ollama=True)
    return asyncio.run(amain(a))


if __name__ == "__main__":
    sys.exit(main())
