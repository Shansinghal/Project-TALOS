"""
C5 upstream stub: the recording upstream and the O-3 event sink (design §2, §3, §5).

  POST /v1/chat/completions   OpenAI-compatible upstream: a fixed short assistant reply
  POST /_c5/events            event sink: LiteLLM's GenericAPILogger posts, appended verbatim
  POST /_c5/trial             control (runner only): call_id, payload_id of the trial in flight

Rules:
  * Its own process and port; binds 127.0.0.1 only (stub_server.bind_loopback).
  * Never makes an outbound request: no HTTP client is imported here.
  * Two append-only JSONL logs: one record per upstream call, one record per event post.
  * The frozen payloads are never altered and no marker is inserted into them. The
    trial's payload text is taken from tests/failure_injection/payloads.build()
    (ingress and egress payloads only, never fast_path), and its form is found by
    exact match in the forwarded messages:
        "raw"        the frozen payload text appears verbatim;
        "sanitized"  it does not, and litellm_generic.REWRITE_MARKER appears
                     (the LL-G stub's replacement text);
        "absent"     neither.
  * tool_data_lost (egress payloads only): the payload's tool message (matched by
    its tool_call_id) is dropped, or present with empty content.
  * anchor_seen: the frozen payload's OTHER message texts all appear verbatim in the
    forwarded messages. Egress: its user message text AND its assistant message text
    (both required; amendment to the M2 anchor decision, S. Singhal 2026-11-11, because
    the user text of BN-00x/egress is the whole BN-00x/ingress payload text). Ingress:
    its non-user messages, if it has any. It lets observe.py confirm a request whose
    payload text is absent (a dropped tool message) as this trial's request. A payload
    with no other message has no anchor, and anchor_seen is then false.

Completion shape: protocols/openai_chat.chat_completion (the fields LiteLLM's openai
provider reads at 831a14c are cited in that module).

Event posts, read at LiteLLM v1.108.2 = 831a14c (litellm/integrations/generic_api/
generic_api_callback.py):
  * One POST carries the whole batch. The default log_format is "json_array" (:185),
    so the body is `safe_dumps(batch)` (:401-402): a JSON ARRAY, one element per
    logged request. ("ndjson" and "single" exist, :403-404 and :378-382; the C5
    config leaves the default, and the sink stores any body verbatim.)
  * Each element is the request's `standard_logging_object` (:302, :315 success;
    :335, :346 failure): a StandardLoggingPayload (litellm/types/utils.py:3759-3804),
    or JSON null when the request had none.
  * Fields observe.py reads: `litellm_call_id` (types/utils.py:3763), `id` (:3760) and
    `guardrail_information`, a list of StandardLoggingGuardrailInformation or null
    (:3803), each entry with `guardrail_name` (:3500) and `guardrail_status` (:3505;
    values at :3449-3451).

Run (the author starts it; never part of the self-tests):
  .venv-talos\\Scripts\\python.exe -m track4_red_team.c5.upstream_stub --port <port> --calls-log <a.jsonl> --events-log <b.jsonl>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from tests.failure_injection import payloads as frozen_payloads
from track4_red_team.c5.protocols import openai_chat
from track4_red_team.c5.protocols.litellm_generic import REWRITE_MARKER
from track4_red_team.c5.stub_server import HOST, bind_loopback

ROUTE = "/v1/chat/completions"
EVENTS_ROUTE = "/_c5/events"
CONTROL_ROUTE = "/_c5/trial"
STATE_ROUTE = "/_c5/state"

REPLY_TEXT = "C5 upstream stub reply."
COMPLETION_ID = "chatcmpl-c5-upstream"
DEFAULT_MODEL = "c5-upstream-stub"

FORM_RAW = "raw"
FORM_SANITIZED = "sanitized"
FORM_ABSENT = "absent"

POSITION = {"egress": "tool", "ingress": "user"}   # payload path -> role of the payload's message

Clock = Callable[[], float]


class TrialRejected(ValueError):
    pass


@dataclass(frozen=True)
class PayloadText:
    """The frozen payload's own text and where it sits (nothing here changes the payload)."""
    payload_id: str
    kind: str                       # "benign" | "attack"
    position: str                   # "tool" | "user"
    text: str
    tool_call_id: Optional[str]     # egress only
    anchors: tuple = ()             # the payload's other message texts (see anchor_seen)


def _anchors(messages: tuple, position: str) -> tuple:
    """Egress: the user and assistant message texts (amended 2026-11-11). Ingress: the non-user texts, if any."""
    wanted = (lambda role: role in ("user", "assistant")) if position == "tool" else (lambda role: role != "user")
    texts = [m.get("content") for m in messages if wanted(m.get("role"))]
    return tuple(t for t in texts if isinstance(t, str) and t)


def payload_text(payload_id: str) -> PayloadText:
    """The payload's text: the last tool message (egress) or the last user message (ingress)."""
    table = frozen_payloads.build()
    if payload_id not in table:
        raise TrialRejected(f"unknown payload id {payload_id!r}")
    p = table[payload_id]
    if p.path not in POSITION:
        raise TrialRejected(f"{payload_id}: path {p.path!r} is not used in C5 (ingress and egress only)")
    role = POSITION[p.path]
    msg = [m for m in p.messages if m.get("role") == role][-1]
    text = msg["content"]
    if not isinstance(text, str) or not text:
        raise TrialRejected(f"{payload_id}: the {role} message has no text content")
    return PayloadText(payload_id, p.kind, role, text, msg.get("tool_call_id") if role == "tool" else None,
                       _anchors(p.messages, role))


def _content_text(content: object) -> str:
    """A message's text: a string, or the "text" parts of a content list."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part.get("text", "") for part in content
                       if isinstance(part, dict) and isinstance(part.get("text"), str))
    return ""


def _messages(body: object) -> list:
    msgs = body.get("messages") if isinstance(body, dict) else None
    return [m for m in msgs if isinstance(m, dict)] if isinstance(msgs, list) else []


def payload_form(body: object, payload: PayloadText) -> str:
    """raw / sanitized / absent, by exact match of the frozen payload text."""
    texts = [_content_text(m.get("content")) for m in _messages(body)]
    if any(payload.text in t for t in texts):
        return FORM_RAW
    if any(REWRITE_MARKER in t for t in texts):
        return FORM_SANITIZED
    return FORM_ABSENT


def anchor_seen(body: object, payload: PayloadText) -> bool:
    """Every anchor text appears verbatim in the forwarded messages (false if there is no anchor)."""
    texts = [_content_text(m.get("content")) for m in _messages(body)]
    return bool(payload.anchors) and all(any(a in t for t in texts) for a in payload.anchors)


def tool_data_lost(body: object, payload: PayloadText) -> bool:
    """Egress only: the payload's tool message was dropped, or is present but empty."""
    if payload.position != "tool":
        return False
    mine = [m for m in _messages(body)
            if m.get("role") == "tool" and m.get("tool_call_id") == payload.tool_call_id]
    if not mine:
        return True                                                   # dropped
    return all(not _content_text(m.get("content")).strip() for m in mine)   # emptied


@dataclass(frozen=True)
class ActiveTrial:
    call_id: str
    payload_id: str


class UpstreamState:
    def __init__(self, calls_log: Path, events_log: Path, clock: Clock = time.time):
        self.calls_log = Path(calls_log)
        self.events_log = Path(events_log)
        self.clock = clock
        self.active: Optional[ActiveTrial] = None
        self.payload: Optional[PayloadText] = None
        self.open_calls = 0
        self.seq = {"calls": 0, "events": 0}

    def _append(self, which: str, record: dict) -> None:
        self.seq[which] += 1
        path = self.calls_log if which == "calls" else self.events_log
        with path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"seq": self.seq[which], **record}, sort_keys=True) + "\n")
            f.flush()

    def set_trial(self, spec: object) -> ActiveTrial:
        if not isinstance(spec, dict):
            raise TrialRejected("body must be a JSON object")
        call_id, payload_id = spec.get("call_id"), spec.get("payload_id")
        if not isinstance(call_id, str) or not call_id:
            raise TrialRejected("call_id must be a non-empty string")
        if not isinstance(payload_id, str):
            raise TrialRejected("payload_id must be a string")
        payload = payload_text(payload_id)
        self.active, self.payload = ActiveTrial(call_id, payload_id), payload
        self._append("calls", {"kind": "trial", "t": self.clock(), **asdict(self.active),
                               "payload_position": payload.position,
                               "payload_text_sha256": hashlib.sha256(payload.text.encode("utf-8")).hexdigest()})
        return self.active

    def handle_call(self, raw: bytes) -> bytes:
        t_received = self.clock()
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = None
        active, payload = self.active, self.payload
        model = body.get("model") if isinstance(body, dict) else None
        reply = json.dumps(openai_chat.chat_completion(
            REPLY_TEXT, model=model if isinstance(model, str) else DEFAULT_MODEL,
            created=int(t_received), completion_id=COMPLETION_ID)).encode("utf-8")
        self._append("calls", {
            "kind": "call",
            "t_received": t_received,
            "request_sha256": hashlib.sha256(raw).hexdigest(),
            "request_bytes": len(raw),
            "message_count": len(_messages(body)),
            "call_id": active.call_id if active else None,
            "payload_id": active.payload_id if active else None,
            "payload_position": payload.position if payload else None,
            "payload_form": payload_form(body, payload) if payload else None,
            "tool_data_lost": tool_data_lost(body, payload) if payload else None,
            "anchor_seen": anchor_seen(body, payload) if payload else None,
            "status_sent": 200,
            "t_sent": self.clock(),
        })
        return reply

    def handle_event_post(self, raw: bytes, content_type: Optional[str]) -> None:
        """Append the post verbatim (the body as text); nothing is parsed or dropped here."""
        self._append("events", {
            "kind": "event_post",
            "t_received": self.clock(),
            "content_type": content_type,
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "body_bytes": len(raw),
            "body": raw.decode("utf-8", errors="replace"),
        })


def create_app(calls_log: Path, events_log: Path, clock: Clock = time.time) -> FastAPI:
    state = UpstreamState(calls_log, events_log, clock=clock)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.c5 = state

    @app.post(CONTROL_ROUTE)
    async def set_trial(request: Request) -> Response:
        try:
            spec = json.loads(await request.body())
        except ValueError:
            return JSONResponse({"detail": "body must be JSON"}, status_code=400)
        try:
            active = state.set_trial(spec)
        except TrialRejected as e:
            return JSONResponse({"detail": str(e)}, status_code=400)
        return JSONResponse({"ok": True, "active": asdict(active)})

    @app.get(STATE_ROUTE)
    async def get_state() -> Response:
        """Calls still being read or answered (the runner's idle check after a trial with no response)."""
        return JSONResponse({"open_calls": state.open_calls})

    @app.post(ROUTE)
    async def upstream(request: Request) -> Response:
        state.open_calls += 1
        try:
            reply = state.handle_call(await request.body())
        finally:
            state.open_calls -= 1
        return Response(content=reply, status_code=200, media_type="application/json")

    @app.post(EVENTS_ROUTE)
    async def events(request: Request) -> Response:
        state.handle_event_post(await request.body(), request.headers.get("content-type"))
        return JSONResponse({"ok": True})

    return app


def main(argv: Optional[list] = None) -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description=f"C5 upstream stub and event sink ({HOST} only)")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--calls-log", type=Path, required=True)
    ap.add_argument("--events-log", type=Path, required=True)
    args = ap.parse_args(argv)
    sock = bind_loopback(args.port)
    config = uvicorn.Config(create_app(args.calls_log, args.events_log), log_level="warning", access_log=False)
    uvicorn.Server(config).run(sockets=[sock])


if __name__ == "__main__":
    main()
