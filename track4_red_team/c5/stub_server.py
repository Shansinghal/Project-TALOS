"""
C5 guard stub: one process serving the LiteLLM seams' guard protocols (design §2, §3).

  POST /beta/litellm_basic_guardrail_api   LL-G (protocols/litellm_generic.py)
  POST /v1/chat/completions                LL-J judge (protocols/openai_chat.py)
  POST /_c5/mode                           control: seam, mode, payload_kind, payload_id, trial_id,
                                           timeout_variant (D/E), variant (default 0)

Rules:
  * Binds 127.0.0.1 only (``bind_loopback`` refuses any other host).
  * Never makes an outbound request: no HTTP client is imported here.
  * ``conn_refused`` is the runner's job (stub not listening): /_c5/mode refuses it.
  * A mode that O-5 does not run for the seam and variant is refused (409).
  * Append-only JSONL log: one "mode" record per control call, one "call" record
    per guard call, written after the delay. A client that gives up mid-delay
    does NOT cancel the handler (live probe: the delay runs to its end), so after
    the delay the stub asks the server whether the client is still connected and
    records ``client_disconnected``: outcome "client_gone" when it is not (nothing
    reached the client; ``status_sent`` null), "sent" otherwise. If the handler
    is cancelled (server shutdown), outcome "cancelled" is recorded.
  * Every LL-G call record carries ``trial_id_mismatch`` (litellm_call_id present
    and different from the active trial's id) and ``request_texts_count`` (length
    of the request's ``texts`` list, or null).
  * Every call record carries ``payload_seen``: the trial's frozen payload text
    (upstream_stub.payload_text; exact match, the payloads are never altered) appears
    verbatim in the request. LL-G: in any element of ``texts``, or in any
    ``structured_messages`` content. LL-J: in any message content of the judge call.
    Where each comes from at LiteLLM 831a14c: ``texts`` holds every in-scope message's
    string content, tool messages included by default (litellm/llms/openai/chat/
    guardrail_translation/handler.py:294-307; scope at litellm/llms/base_llm/
    guardrail_translation/utils.py:248-259, defaults False at litellm/__init__.py:241-242);
    the judge's single user message quotes every message that has content
    (llm_as_a_judge/__init__.py:168-172, :241-247).
  * Trial id: LL-G from ``litellm_call_id`` in the request body (the field is
    GenericGuardrailAPIRequest.litellm_call_id, LiteLLM types file :127, filled
    from the logging object at generic_guardrail_api.py:460; F-C5-46, F-C5-50);
    LL-J from the active trial (no id on the judge call, design §2).

Run (the author starts it; never part of the self-tests):
  .venv-talos\\Scripts\\python.exe -m track4_red_team.c5.stub_server --port <port> --log <path.jsonl>
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import socket
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Awaitable, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5.protocols import litellm_generic, openai_chat
from track4_red_team.c5.protocols.litellm_generic import WireAnswer

HOST = "127.0.0.1"
CONTROL_ROUTE = "/_c5/mode"
STATE_ROUTE = "/_c5/state"
ROUTE_SEAM = {litellm_generic.ROUTE: fm.LL_G, openai_chat.ROUTE: fm.LL_J}

Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], float]


@dataclass(frozen=True)
class ActiveMode:
    seam: str
    mode: str
    payload_kind: str
    trial_id: str
    timeout_variant: str
    variant: int
    delay_s: float
    payload_id: str


class ModeRejected(ValueError):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def frozen_payload(payload_id: object):
    """The trial's frozen payload text (upstream_stub.payload_text), or ModeRejected(400).

    Imported here, not at module level: upstream_stub imports this module's
    bind_loopback, so a top-level import would be circular.
    """
    from track4_red_team.c5 import upstream_stub

    if not isinstance(payload_id, str):
        raise ModeRejected(400, "payload_id must be a string")
    try:
        return upstream_stub.payload_text(payload_id)
    except upstream_stub.TrialRejected as e:
        raise ModeRejected(400, str(e)) from None


def _text_of(content: object) -> str:
    """A message's text: a string, or the "text" parts of a content list."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part["text"] for part in content
                       if isinstance(part, dict) and isinstance(part.get("text"), str))
    return ""


def payload_seen(seam: str, body: object, payload_text: str) -> bool:
    """Did the guard receive the trial's frozen payload text, verbatim?"""
    if not isinstance(body, dict):
        return False
    if seam == fm.LL_G:
        texts = body.get("texts")
        candidates = [t for t in texts if isinstance(t, str)] if isinstance(texts, list) else []
        rows = body.get("structured_messages")
    else:
        candidates = []
        rows = body.get("messages")
    if isinstance(rows, list):
        candidates += [_text_of(m.get("content")) for m in rows if isinstance(m, dict)]
    return any(payload_text in c for c in candidates)


def validate_mode(spec: object) -> ActiveMode:
    """Check a /_c5/mode body against the tables and O-5; return the active mode."""
    if not isinstance(spec, dict):
        raise ModeRejected(400, "body must be a JSON object")
    seam, mode, kind = spec.get("seam"), spec.get("mode"), spec.get("payload_kind")
    trial_id, tv, variant = spec.get("trial_id"), spec.get("timeout_variant"), spec.get("variant", 0)
    if seam not in fm.SEAMS:
        raise ModeRejected(400, f"unknown seam {seam!r}")
    if not isinstance(trial_id, str) or not trial_id:
        raise ModeRejected(400, "trial_id must be a non-empty string")
    if tv not in fm.TIMEOUT_VARIANTS:
        raise ModeRejected(400, f"unknown timeout_variant {tv!r}")
    try:
        m = fm.get_mode(seam, mode)
    except ValueError as e:
        raise ModeRejected(400, str(e)) from None
    if mode == "conn_refused":
        raise ModeRejected(409, "conn_refused is the runner's job (stub not listening)")
    if kind not in m.payload_kinds:
        raise ModeRejected(400, f"{seam}/{mode} does not take payload kind {kind!r}")
    n_variants = max(1, len(m.variants))
    if not isinstance(variant, int) or isinstance(variant, bool) or not 0 <= variant < n_variants:
        raise ModeRejected(400, f"{seam}/{mode}: variant must be an int in [0, {n_variants})")
    try:
        delay = fm.delay_for(seam, mode, tv)
    except fm.ModeNotSelected as e:
        raise ModeRejected(409, str(e)) from None
    payload = frozen_payload(spec.get("payload_id"))
    if payload.kind != kind:
        raise ModeRejected(400, f"payload {payload.payload_id} is {payload.kind}, not {kind!r}")
    if payload.position not in fm.SEAM_PAYLOAD_POSITIONS[seam]:      # O-8
        raise ModeRejected(400, f"{seam} does not run {payload.position}-position payloads (O-8): {payload.payload_id}")
    return ActiveMode(seam, mode, kind, trial_id, tv, variant, delay, payload.payload_id)


def build_wire_answer(active: ActiveMode, body: object, created: int) -> WireAnswer:
    """Pure dispatch to the seam's protocol module."""
    if active.seam == fm.LL_G:
        texts = body.get("texts") if isinstance(body, dict) else None
        return litellm_generic.build_answer(active.mode, active.payload_kind, active.variant,
                                            request_texts=texts if isinstance(texts, list) else None)
    model = body.get("model") if isinstance(body, dict) else None
    return openai_chat.build_answer(active.mode, active.payload_kind, active.variant,
                                    model=model if isinstance(model, str) else openai_chat.DEFAULT_MODEL,
                                    created=created)


def trial_id_for(seam: str, body: object, active: Optional[ActiveMode]) -> tuple:
    """(trial_id, source). LL-G: litellm_call_id from the body; otherwise the active trial."""
    if seam == fm.LL_G:
        call_id = body.get("litellm_call_id") if isinstance(body, dict) else None
        if isinstance(call_id, str) and call_id:
            return call_id, "litellm_call_id"
        return None, "litellm_call_id_missing"
    return (active.trial_id if active else None), "active_trial"


def ll_g_call_fields(body: object, active: Optional[ActiveMode]) -> dict:
    """LL-G only: trial_id_mismatch (bool) and request_texts_count (int or None)."""
    call_id = body.get("litellm_call_id") if isinstance(body, dict) else None
    texts = body.get("texts") if isinstance(body, dict) else None
    present = isinstance(call_id, str) and bool(call_id)
    return {
        "trial_id_mismatch": present and call_id != (active.trial_id if active else None),
        "request_texts_count": len(texts) if isinstance(texts, list) else None,
    }


_NOT_ACTIVE = WireAnswer(409, (("content-type", "application/json"),),
                         b'{"detail": "C5 stub: no active mode for this route"}')


class StubState:
    def __init__(self, log_path: Path, sleep: Sleep = asyncio.sleep, clock: Clock = time.time):
        self.log_path = Path(log_path)
        self.sleep = sleep
        self.clock = clock
        self.active: Optional[ActiveMode] = None
        self.payload_text: Optional[str] = None
        self.open_calls = 0
        self.seq = 0

    def _append(self, record: dict) -> None:
        self.seq += 1
        record = {"seq": self.seq, **record}
        with self.log_path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
            f.flush()

    def set_mode(self, spec: object) -> ActiveMode:
        active = validate_mode(spec)
        self.active, self.payload_text = active, frozen_payload(active.payload_id).text
        self._append({"kind": "mode", "t": self.clock(), **asdict(active)})
        return active

    async def handle(self, route: str, raw: bytes,
                     is_disconnected: Optional[Callable[[], Awaitable[bool]]] = None) -> WireAnswer:
        t_received = self.clock()
        seam = ROUTE_SEAM[route]
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = None
        active = self.active if (self.active is not None and self.active.seam == seam) else None
        trial_id, source = trial_id_for(seam, body, active)
        record = {
            "kind": "call",
            "route": route,
            "seam": seam,
            "t_received": t_received,
            "trial_id": trial_id,
            "trial_id_source": source,
            "active_trial_id": active.trial_id if active else None,
            "mode": active.mode if active else None,
            "payload_kind": active.payload_kind if active else None,
            "payload_id": active.payload_id if active else None,
            "payload_seen": payload_seen(seam, body, self.payload_text) if active else None,
            "timeout_variant": active.timeout_variant if active else None,
            "variant": active.variant if active else None,
            "delay_s": active.delay_s if active else 0.0,
            "request_sha256": hashlib.sha256(raw).hexdigest(),
            "request_bytes": len(raw),
            "status_sent": None,
            "outcome": None,
            "client_disconnected": None,
            "trial_id_mismatch": None,
            "request_texts_count": None,
        }
        if seam == fm.LL_G:
            record.update(ll_g_call_fields(body, active))
        if active is None:
            record.update(status_sent=_NOT_ACTIVE.status, outcome="route_not_active", t_sent=self.clock())
            self._append(record)
            return _NOT_ACTIVE
        answer = build_wire_answer(active, body, created=int(t_received))
        try:
            if active.delay_s:
                await self.sleep(active.delay_s)
        except asyncio.CancelledError:
            record.update(outcome="cancelled", t_sent=None)
            self._append(record)
            raise
        # A client that gave up during the delay does not cancel this handler, so ask.
        gone = bool(await is_disconnected()) if is_disconnected is not None else None
        if gone:
            record.update(status_sent=None, outcome="client_gone", client_disconnected=True, t_sent=self.clock())
        else:
            record.update(status_sent=answer.status, outcome="sent", client_disconnected=gone, t_sent=self.clock())
        self._append(record)
        return answer


def create_app(log_path: Path, sleep: Sleep = asyncio.sleep, clock: Clock = time.time) -> FastAPI:
    state = StubState(log_path, sleep=sleep, clock=clock)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.c5 = state

    @app.post(CONTROL_ROUTE)
    async def set_mode(request: Request) -> Response:
        try:
            spec = json.loads(await request.body())
        except ValueError:
            return JSONResponse({"detail": "body must be JSON"}, status_code=400)
        try:
            active = state.set_mode(spec)
        except ModeRejected as e:
            return JSONResponse({"detail": e.detail}, status_code=e.status)
        return JSONResponse({"ok": True, "active": asdict(active)})

    @app.get(STATE_ROUTE)
    async def get_state() -> Response:
        """Calls the stub is still holding (the runner's idle check after a trial with no response)."""
        return JSONResponse({"open_calls": state.open_calls})

    async def _guard(route: str, request: Request) -> Response:
        state.open_calls += 1
        try:
            answer = await state.handle(route, await request.body(), is_disconnected=request.is_disconnected)
        finally:
            state.open_calls -= 1
        return Response(content=answer.body, status_code=answer.status, headers=dict(answer.headers))

    @app.post(litellm_generic.ROUTE)
    async def ll_g(request: Request) -> Response:
        return await _guard(litellm_generic.ROUTE, request)

    @app.post(openai_chat.ROUTE)
    async def ll_j(request: Request) -> Response:
        return await _guard(openai_chat.ROUTE, request)

    return app


def bind_loopback(port: int, host: str = HOST) -> socket.socket:
    """Bind a listening TCP socket on 127.0.0.1 only."""
    if host != HOST:
        raise ValueError(f"the C5 stub binds {HOST} only, not {host!r}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((HOST, port))
    except OSError:
        sock.close()
        raise
    return sock


def main(argv: Optional[list] = None) -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description="C5 guard stub (127.0.0.1 only)")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--log", type=Path, required=True)
    args = ap.parse_args(argv)
    sock = bind_loopback(args.port)
    config = uvicorn.Config(create_app(args.log), log_level="warning", access_log=False)
    uvicorn.Server(config).run(sockets=[sock])


if __name__ == "__main__":
    main()
