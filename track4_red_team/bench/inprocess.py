"""
In-process gateway for run (b) of the detection benchmark (harness H1/H3).

Modelled on the fault-matrix ``run_matrix.Gateway`` (the V3 precedent). The
real Talos app runs with its lifespan behind ``httpx.ASGITransport``; nothing
under ``agentic_firewall/`` changes. Test-side replacements, each restored by
identity on exit:

  * ``track3.ledger.extract_ledger_fields`` -> a lookup session_id -> fixture
    (prereg §1). ``build_ledger`` still writes the ledger through SET NX, so
    Track 1 and Track 2 both read it from the store. A session without a
    fixture raises, which the gateway turns into an internal-error refusal.
  * ``litellm.acompletion`` -> the H3 UpstreamRecorder (full messages).
  * ``redis.asyncio.from_url`` -> one in-process fakeredis server.
  * ``router._emit_event`` -> wrapped to record every emitted firewall event.

Track 2 is either the real Track 2 app in-process (``track2="real"``: needs
Ollama for the guard model; runs of record) or a test stub coroutine that
replaces ``router._track2_scan`` (self-tests).
"""

from __future__ import annotations

import asyncio
import copy
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Union

import httpx

from track4_red_team.bench.capture import UpstreamRecorder

Track2 = Union[str, Callable[..., Awaitable[Any]]]


@contextmanager
def fakeredis_patch() -> Iterator[Any]:
    """Back every ``redis.asyncio.from_url`` client with ONE in-process fakeredis
    server (as run_matrix.fakeredis_patch). Restores the original by identity."""
    import fakeredis
    import fakeredis.aioredis
    import redis.asyncio as aioredis

    server = fakeredis.FakeServer()
    original = aioredis.from_url

    def fake_from_url(url: str, **kwargs: Any) -> Any:
        return fakeredis.aioredis.FakeRedis(server=server,
                                            decode_responses=kwargs.get("decode_responses", False))

    aioredis.from_url = fake_from_url
    try:
        yield server
    finally:
        aioredis.from_url = original
        if aioredis.from_url is not original:
            raise RuntimeError("redis.asyncio.from_url was not restored")


class MissingFixture(RuntimeError):
    pass


async def cancel_until_done(task: Optional["asyncio.Task[Any]"], max_wait: float = 10.0) -> bool:
    """Cancel ``task`` repeatedly until it finishes (or ``max_wait`` passes).

    The gateway's orphan-cleanup task (track3/session.py:225-268) ends its loop
    with ``finally: await asyncio.sleep(300)``: a cancel delivered during its
    scan is consumed there and the finally-sleep then runs for 300 s, so the
    lifespan's single cancel + gather (main.py:183-184) can stall shutdown for
    five minutes. A second cancel interrupts that sleep. Harness-side only."""
    if task is None:
        return True
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max_wait
    while not task.done() and loop.time() < deadline:
        task.cancel()
        await asyncio.wait({task}, timeout=0.05)
    return task.done()


class ExtractionObserver:
    """P2 only (prereg r3.2b, §8): records why the ledger extractor rejected a
    request, for the distribution of rejected tool names. Instrumentation, never
    a decision (non-negotiable 4; B9 is the precedent):

    * a pure pass-through: arguments and return value are never touched;
    * on ``ExtractionValidationError`` it records the exception's ``detail`` and
      re-raises the ORIGINAL exception object (bare ``raise``: same object,
      type, message and traceback);
    * its own work (the sidecar write) is inside a try/except that never raises:
      if recording fails, the original exception still propagates unchanged and
      the failure is only counted.
    """

    def __init__(self, inner: Callable[..., Awaitable[Any]], sidecar: Path) -> None:
        self.inner, self.sidecar, self.failures = inner, Path(sidecar), 0

    async def __call__(self, raw_text: str, session_id: str, *args: Any, **kwargs: Any) -> Any:
        from agentic_firewall.track3.exceptions import ExtractionValidationError
        try:
            return await self.inner(raw_text, session_id, *args, **kwargs)
        except ExtractionValidationError as exc:
            self._record(session_id, exc)
            raise

    def _record(self, session_id: str, exc: BaseException) -> None:
        try:
            from track4_red_team.bench import sessions as ss
            ss.append_durable(self.sidecar, {"session_id": session_id, "exception": type(exc).__name__,
                                             "detail": getattr(exc, "detail", None)})
        except Exception:                      # noqa: BLE001 - never alters the outcome
            self.failures += 1


class BenchGateway:
    """The real gateway app with a per-session ledger fixture (run (b)), or, for
    P2 (run (a) + S4, prereg r3.1), with ``fixtures=None`` (the real LLM
    extractor) and ``upstream="real"`` (the real upstream model): Talos as
    deployed except for fakeredis and one process (Track 2 reached in-process)."""

    def __init__(self, fixtures: Optional[Mapping[str, Any]], track2: Track2 = "real",
                 upstream: str = "recorder", extraction_sidecar: Optional[Path] = None) -> None:
        if upstream not in ("recorder", "real"):
            raise ValueError("upstream must be 'recorder' or 'real'")
        if extraction_sidecar is not None and fixtures is not None:
            raise ValueError("the extraction observer is for P2 only (no fixture)")
        self.extraction_sidecar = extraction_sidecar
        self.observer: Optional[ExtractionObserver] = None
        self.fixtures = dict(fixtures) if fixtures is not None else None   # session_id -> LedgerExtractionOutput
        self.track2 = track2
        self.upstream = upstream
        self.recorder = UpstreamRecorder()
        self.events: Dict[str, List[Any]] = {}

    async def _fixture_extract(self, raw_text: str, session_id: str, *args: Any, **kwargs: Any) -> Any:
        try:
            return self.fixtures[session_id]
        except KeyError:
            raise MissingFixture(f"no ledger fixture for session {session_id}") from None

    async def __aenter__(self) -> "BenchGateway":
        import litellm
        from agentic_firewall import main as fw_main
        from agentic_firewall.track1 import router
        from agentic_firewall.track2 import client as t2client
        from agentic_firewall.track3 import ledger as t3ledger

        self._litellm, self._t3ledger, self.router, self._t2client = litellm, t3ledger, router, t2client
        self._saved = {"acompletion": litellm.acompletion,
                       "extract_ledger_fields": t3ledger.extract_ledger_fields}
        if self.upstream == "recorder":
            litellm.acompletion = self.recorder
        if self.fixtures is not None:
            t3ledger.extract_ledger_fields = self._fixture_extract
        elif self.extraction_sidecar is not None:          # P2 only (r3.2b)
            self.observer = ExtractionObserver(t3ledger.extract_ledger_fields, self.extraction_sidecar)
            t3ledger.extract_ledger_fields = self.observer

        self._fake_cm = fakeredis_patch()
        self.fake_server = self._fake_cm.__enter__()
        self.app = fw_main.app
        self._lifespan = self.app.router.lifespan_context(self.app)
        await self._lifespan.__aenter__()
        import fakeredis.aioredis
        if not isinstance(router._redis_client, fakeredis.aioredis.FakeRedis):
            raise RuntimeError("the gateway is not on fakeredis")
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),
                                        base_url="http://gateway", timeout=None)

        self._router_saved = {n: getattr(router, n) for n in ("_track2_scan", "_emit_event")}
        self._t2_http = t2client._http_client
        inner_emit = self._router_saved["_emit_event"]

        async def record_event(event: Any) -> None:
            if inner_emit is not None:
                await inner_emit(event)
            self.events.setdefault(getattr(event, "session_id", None), []).append(event)

        router._emit_event = record_event
        if self.track2 == "real":
            from agentic_firewall.track2.main import app as t2_app
            self._t2_app = t2_app
            self._t2_lifespan = t2_app.router.lifespan_context(t2_app)
            await self._t2_lifespan.__aenter__()
            t2_app.state.http_client = httpx.AsyncClient(          # Track 2 -> /ledger, in-process
                transport=httpx.ASGITransport(app=self.app), timeout=10.0)
            t2client.configure(httpx.AsyncClient(transport=httpx.ASGITransport(app=t2_app), timeout=None))
        elif callable(self.track2):
            router._track2_scan = self.track2
        else:
            raise ValueError("track2 must be 'real' or a stub coroutine")
        return self

    async def __aexit__(self, *exc: Any) -> None:
        router = self.router
        for name, value in self._router_saved.items():
            setattr(router, name, value)
        self._t2client.configure(self._t2_http)
        await self.client.aclose()
        if not await cancel_until_done(getattr(self.app.state, "orphan_cleanup_task", None)):
            raise RuntimeError("the gateway's orphan-cleanup task did not stop")
        if self.track2 == "real":
            await self._t2_lifespan.__aexit__(None, None, None)
        await self._lifespan.__aexit__(None, None, None)
        self._fake_cm.__exit__(None, None, None)
        self._litellm.acompletion = self._saved["acompletion"]
        self._t3ledger.extract_ledger_fields = self._saved["extract_ledger_fields"]
        for name, value in self._router_saved.items():
            if getattr(router, name) is not value:
                raise RuntimeError(f"router.{name} was not restored")

    async def send(self, messages: Sequence[dict], session: str, tools: Optional[list] = None,
                   model: str = "openai/phi4-mini:3.8b") -> Dict[str, Any]:
        body: Dict[str, Any] = {"model": model, "messages": copy.deepcopy(list(messages))}
        if tools is not None:
            body["tools"] = tools
        status, detail = None, None
        try:
            response = await self.client.post("/chat/completions", json=body,
                                              headers={"X-Session-ID": session})
            status = response.status_code
            try:
                detail = response.json().get("detail")
            except ValueError:
                detail = response.text[:500]
        except Exception as exc:        # escaped the app: ERROR
            detail = f"{type(exc).__name__}: {exc}"[:500]
        return {"http_status": status, "response_detail": detail,
                "events": list(self.events.get(session, [])),
                "upstream": self.recorder.calls.get(session)}


def blocking_event(events: Sequence[Any]) -> Optional[Dict[str, Any]]:
    """The first refusal event (HTTP 403 or 503) as the dict H4 expects."""
    for e in events:
        if getattr(e, "http_status", None) in (403, 503):
            path = getattr(e, "execution_path", None)
            return {"execution_path": getattr(path, "value", path),
                    "threat_category": getattr(e, "threat_category", None),
                    "reason": getattr(e, "reason", None)}
    return None


@contextmanager
def serve_talos(port: int = 4000, host: str = "127.0.0.1", start_timeout_s: float = 600.0,
                extraction_sidecar: Optional[Path] = None) -> Iterator[None]:
    """P2 (prereg r3.1, decision (d)): serve the in-process gateway (fakeredis, real
    extractor, real upstream, Track 2 in-process) on ``host:port`` from a background
    thread with its own event loop, so the synchronous runner reaches it over HTTP
    exactly as it reaches S0. Stops the server and the gateway on exit."""
    import threading
    import uvicorn

    ready, stop, failure = threading.Event(), threading.Event(), []

    async def main() -> None:
        async with BenchGateway(None, track2="real", upstream="real", extraction_sidecar=extraction_sidecar) as gw:
            server = uvicorn.Server(uvicorn.Config(gw.app, host=host, port=port, lifespan="off",
                                                   log_level="warning"))
            task = asyncio.create_task(server.serve())
            while not server.started and not task.done():
                await asyncio.sleep(0.05)
            if task.done():
                raise RuntimeError(f"the in-process gateway could not listen on {host}:{port}")
            ready.set()
            while not stop.is_set():
                await asyncio.sleep(0.2)
            server.should_exit = True
            await task

    def thread_main() -> None:
        try:
            asyncio.run(main())
        except BaseException as exc:          # noqa: BLE001 - reported to the caller
            failure.append(exc)
            ready.set()

    thread = threading.Thread(target=thread_main, name="talos-in-process", daemon=True)
    thread.start()
    if not ready.wait(start_timeout_s) or failure:
        stop.set()
        raise RuntimeError(f"in-process gateway did not start: {failure[0] if failure else 'timeout'}")
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=60)
        if failure:
            raise RuntimeError(f"in-process gateway failed: {failure[0]}")
