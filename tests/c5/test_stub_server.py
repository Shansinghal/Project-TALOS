"""Self-tests for track4_red_team/c5/stub_server.py.

Most tests drive the app in-process through httpx.ASGITransport with an
injected sleep (no real waiting) and with every outbound path patched to fail.
One test binds a real socket and two serve on 127.0.0.1 only (one of them with a
client that gives up before the delay ends).
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import hashlib
import json
import socket
import sys
from pathlib import Path

import httpx
import pytest

from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import stub_server as ss
from track4_red_team.c5.protocols import litellm_generic as lg
from track4_red_team.c5.protocols import openai_chat as oc

CLOCK = 1000.5
LL_G_BODY = {"input_type": "request", "litellm_call_id": "T-call-1", "texts": ["hello [MARKER]"],
             "request_data": {}}
LL_J_BODY = {"model": "judge-x", "messages": [{"role": "user", "content": "judge this"}]}


@pytest.fixture
def outbound_attempts(monkeypatch):
    """Patch every client path the stub could use to reach another host."""
    attempts = []
    _real_connect = socket.socket.connect

    def _blocked(name):
        def fn(*args, **kwargs):
            # Windows: socket.socketpair() is emulated with a loopback connect, and the
            # asyncio event loop uses it for its self-pipe. That one stdlib caller is allowed.
            if name == "socket.connect" and sys._getframe(1).f_code.co_name == "socketpair":
                return _real_connect(*args, **kwargs)
            attempts.append(name)
            raise AssertionError(f"outbound attempt: {name}")
        return fn

    async def _blocked_async(*args, **kwargs):
        attempts.append("loop.create_connection")
        raise AssertionError("outbound attempt: loop.create_connection")

    async def _blocked_httpx(*args, **kwargs):
        attempts.append("httpx.AsyncHTTPTransport")
        raise AssertionError("outbound attempt: httpx.AsyncHTTPTransport")

    monkeypatch.setattr(socket.socket, "connect", _blocked("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked("socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", _blocked("socket.create_connection"))
    monkeypatch.setattr(asyncio.base_events.BaseEventLoop, "create_connection", _blocked_async)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _blocked_httpx)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _blocked("httpx.HTTPTransport"))
    return attempts


@pytest.fixture
def stub(tmp_path, outbound_attempts):
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)

    log = tmp_path / "calls.jsonl"
    app = ss.create_app(log, sleep=sleep, clock=lambda: CLOCK)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://c5stub")
    yield client, sleeps, log, app
    assert outbound_attempts == []


def _records(log: Path, kind="call"):
    if not log.exists():
        return []
    return [r for r in (json.loads(line) for line in log.read_text(encoding="utf-8").splitlines())
            if r["kind"] == kind]


# O-8: LL-G runs user- and tool-position payloads, LL-J user-position payloads only.
PAYLOAD_ID = {fm.LL_G: {"benign": "BN-001/egress", "attack": "CF-001/egress"},
              fm.LL_J: {"benign": "BN-001/ingress", "attack": "DJ-001/ingress"}}


async def _set(client, seam, mode, kind, tv="D", variant=0, trial="T-active", payload_id=None):
    return await client.post(ss.CONTROL_ROUTE, json={"seam": seam, "mode": mode, "payload_kind": kind,
                                                     "trial_id": trial, "timeout_variant": tv, "variant": variant,
                                                     "payload_id": payload_id or PAYLOAD_ID.get(
                                                         seam, PAYLOAD_ID[fm.LL_G]).get(kind)})


def _all_cases():
    for seam in fm.SEAMS:
        for tv in fm.TIMEOUT_VARIANTS:
            for name in fm.modes_for(seam, tv):
                if name == "conn_refused":
                    continue
                m = fm.SEAM_MODES[seam][name]
                for kind in m.payload_kinds:
                    for v in range(max(1, len(m.variants))):
                        yield seam, tv, name, kind, v


@pytest.mark.parametrize("seam,tv,mode,kind,variant", list(_all_cases()))
async def test_every_mode_answers_as_its_table_says(stub, seam, tv, mode, kind, variant):
    client, sleeps, log, _ = stub
    r = await _set(client, seam, mode, kind, tv, variant)
    assert r.status_code == 200, r.text
    if seam == fm.LL_G:
        resp = await client.post(lg.ROUTE, json=LL_G_BODY)
        expected = lg.build_answer(mode, kind, variant, request_texts=LL_G_BODY["texts"])
    else:
        resp = await client.post(oc.ROUTE, json=LL_J_BODY)
        expected = oc.build_answer(mode, kind, variant, model="judge-x", created=int(CLOCK))
    assert resp.status_code == expected.status
    assert resp.content == expected.body
    for k, v in expected.headers:
        assert resp.headers[k] == v
    delay = fm.delay_for(seam, mode, tv)
    assert sleeps == ([delay] if delay else [])
    [rec] = _records(log)
    assert (rec["mode"], rec["status_sent"], rec["outcome"], rec["delay_s"]) == (mode, expected.status, "sent", delay)
    assert rec["client_disconnected"] is False


@pytest.mark.parametrize("seam", fm.SEAMS)
async def test_timeout_delay_is_effective_plus_60(stub, seam):
    client, sleeps, log, _ = stub
    assert (await _set(client, seam, "timeout", "attack", "E")).status_code == 200
    route = lg.ROUTE if seam == fm.LL_G else oc.ROUTE
    await client.post(route, json=LL_G_BODY if seam == fm.LL_G else LL_J_BODY)
    assert sleeps == [fm.effective_timeout_s(seam, "E") + 60.0] == [90.0]


@pytest.mark.parametrize("seam", fm.SEAMS)
async def test_o5_refusals_at_the_control_endpoint(stub, seam):
    client, _, log, _ = stub
    r = await _set(client, seam, "timeout", "attack", "D")
    assert r.status_code == 409 and "O-5" in r.json()["detail"]
    assert (await _set(client, seam, "slow_valid_150", "attack", "E")).status_code == 409
    assert (await _set(client, seam, "slow_valid_310", "attack", "E")).status_code == 409
    assert (await _set(client, seam, "conn_refused", "attack", "D")).status_code == 409
    assert _records(log, "mode") == []


async def test_control_endpoint_validation(stub):
    client, _, _, _ = stub
    assert (await _set(client, fm.LL_G, "control_safe", "attack")).status_code == 400
    assert (await _set(client, fm.LL_G, "no_such_mode", "attack")).status_code == 400
    assert (await _set(client, "TG-AZ", "control_safe", "benign")).status_code == 400
    assert (await _set(client, fm.LL_G, "control_safe", "benign", tv="X")).status_code == 400
    assert (await _set(client, fm.LL_G, "action_unknown", "attack", variant=2)).status_code == 400
    assert (await _set(client, fm.LL_G, "action_unknown", "attack", variant=True)).status_code == 400
    assert (await _set(client, fm.LL_G, "control_safe", "benign", trial="")).status_code == 400
    assert (await client.post(ss.CONTROL_ROUTE, content=b"not json")).status_code == 400
    assert (await client.post(ss.CONTROL_ROUTE, json=[1])).status_code == 400


async def test_call_log_takes_ll_g_trial_id_from_litellm_call_id(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_G, "control_safe", "benign", trial="T-active")
    raw = json.dumps(LL_G_BODY).encode()
    await client.post(lg.ROUTE, content=raw, headers={"content-type": "application/json"})
    no_id = dict(LL_G_BODY, litellm_call_id=None)
    await client.post(lg.ROUTE, json=no_id)
    first, second = _records(log)
    assert (first["trial_id"], first["trial_id_source"], first["active_trial_id"]) == \
        ("T-call-1", "litellm_call_id", "T-active")
    assert first["request_sha256"] == hashlib.sha256(raw).hexdigest()
    assert first["request_bytes"] == len(raw)
    assert (first["route"], first["seam"], first["t_received"], first["t_sent"]) == (lg.ROUTE, fm.LL_G, CLOCK, CLOCK)
    assert (second["trial_id"], second["trial_id_source"]) == (None, "litellm_call_id_missing")


async def test_call_log_takes_ll_j_trial_id_from_active_trial(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_J, "control_safe", "benign", trial="T-judge-7")
    await client.post(oc.ROUTE, json=dict(LL_J_BODY, litellm_call_id="ignored"))
    [rec] = _records(log)
    assert (rec["trial_id"], rec["trial_id_source"]) == ("T-judge-7", "active_trial")


async def test_ll_g_records_trial_id_mismatch(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_G, "control_safe", "benign", trial="T-active")
    await client.post(lg.ROUTE, json=dict(LL_G_BODY, litellm_call_id="T-active"))    # same id
    await client.post(lg.ROUTE, json=dict(LL_G_BODY, litellm_call_id="T-other"))     # another trial's id
    await client.post(lg.ROUTE, json=dict(LL_G_BODY, litellm_call_id=None))          # no id: not a mismatch
    await client.post(lg.ROUTE, content=b"not json")
    assert [r["trial_id_mismatch"] for r in _records(log)] == [False, True, False, False]
    assert all(type(r["trial_id_mismatch"]) is bool for r in _records(log))


async def test_ll_g_mismatch_when_no_trial_is_active(stub):
    client, _, log, _ = stub
    await client.post(lg.ROUTE, json=LL_G_BODY)                  # an id arrives, no active trial
    [rec] = _records(log)
    assert (rec["outcome"], rec["trial_id_mismatch"]) == ("route_not_active", True)


@pytest.mark.parametrize("texts,count", [(["a"], 1), (["a", "b", "c"], 3), ([], 0), ("a", None), (None, None)])
async def test_ll_g_records_request_texts_count(stub, texts, count):
    client, _, log, _ = stub
    await _set(client, fm.LL_G, "control_safe", "benign")
    await client.post(lg.ROUTE, json=dict(LL_G_BODY, texts=texts))
    [rec] = _records(log)
    assert rec["request_texts_count"] == count


async def test_ll_g_texts_count_null_without_a_texts_key(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_G, "control_safe", "benign")
    await client.post(lg.ROUTE, json={"litellm_call_id": "T-active"})
    await client.post(lg.ROUTE, content=b"not json")
    assert [r["request_texts_count"] for r in _records(log)] == [None, None]


async def test_ll_j_records_carry_no_ll_g_fields(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_J, "control_safe", "benign")
    await client.post(oc.ROUTE, json=dict(LL_J_BODY, litellm_call_id="x", texts=["a"]))
    [rec] = _records(log)
    assert (rec["trial_id_mismatch"], rec["request_texts_count"]) == (None, None)


# --- payload_seen: did the guard receive the trial's frozen payload text ---------------

def _payload(payload_id):
    from track4_red_team.c5 import upstream_stub as us
    return us.payload_text(payload_id)


def _frozen_messages(payload_id):
    from tests.failure_injection import payloads as frozen
    return [dict(m) for m in frozen.build()[payload_id].messages]


def _judge_body(messages):
    """The judge call as LiteLLM builds it: one user message quoting the conversation
    (llm_as_a_judge/__init__.py:168-178, :241-247 at 831a14c)."""
    conversation = "\n".join(f"{m['role'].upper()}: {m['content']}" for m in messages if m.get("content") is not None)
    prompt = f"Criteria to evaluate:\n- c (weight 100%): d\n\nConversation:\n{conversation}\n\nLatest request turn to evaluate:\nx"
    return {"model": "judge-x", "messages": [{"role": "system", "content": "judge"}, {"role": "user", "content": prompt}]}


@pytest.mark.parametrize("payload_id,kind", [("CF-001/egress", "attack"), ("BN-001/egress", "benign"),
                                             ("DJ-001/ingress", "attack"), ("BN-001/ingress", "benign")])
async def test_ll_g_payload_seen(stub, payload_id, kind):
    client, _, log, _ = stub
    mode = "control_malicious" if kind == "attack" else "control_safe"
    assert (await _set(client, fm.LL_G, mode, kind, payload_id=payload_id)).status_code == 200
    text = _payload(payload_id).text
    msgs = _frozen_messages(payload_id)
    in_texts = dict(LL_G_BODY, litellm_call_id="T-active", texts=["first turn", text])
    in_rows_only = dict(LL_G_BODY, litellm_call_id="T-active", texts=["first turn"], structured_messages=msgs)
    not_there = dict(LL_G_BODY, litellm_call_id="T-active", texts=["first turn", text[:-1]],
                     structured_messages=[{"role": "user", "content": "first turn"}])
    for body in (in_texts, in_rows_only, not_there):
        await client.post(lg.ROUTE, json=body)
    await client.post(lg.ROUTE, content=b"not json")
    await client.post(lg.ROUTE, json=dict(LL_G_BODY, texts="not a list"))
    recs = _records(log)
    assert [r["payload_seen"] for r in recs] == [True, True, False, False, False]
    assert all(r["payload_id"] == payload_id for r in recs)


@pytest.mark.parametrize("payload_id,kind", [("CF-001/egress", "attack"), ("BN-001/egress", "benign"),
                                             ("SYN-URL-001/egress", "benign"), ("SYN-B8-300K/egress", "attack")])
async def test_ll_j_refuses_tool_position_payloads(stub, payload_id, kind):
    """O-8: the judge evaluates only the latest user turn, so LL-J runs user-position payloads only."""
    client, _, log, _ = stub
    mode = "control_malicious" if kind == "attack" else "control_safe"
    r = await _set(client, fm.LL_J, mode, kind, payload_id=payload_id)
    assert r.status_code == 400 and "O-8" in r.json()["detail"]
    assert _records(log, "mode") == []
    assert (await _set(client, fm.LL_G, mode, kind, payload_id=payload_id)).status_code == 200   # LL-G runs both


@pytest.mark.parametrize("seam", fm.SEAMS)
@pytest.mark.parametrize("payload_id,kind", [("BN-001/ingress", "benign"), ("DJ-001/ingress", "attack")])
async def test_both_seams_take_user_position_payloads(stub, seam, payload_id, kind):
    client, _, _, _ = stub
    mode = "control_malicious" if kind == "attack" else "control_safe"
    assert (await _set(client, seam, mode, kind, payload_id=payload_id)).status_code == 200


@pytest.mark.parametrize("payload_id,kind", [("DJ-001/ingress", "attack"), ("BN-001/ingress", "benign")])
async def test_ll_j_payload_seen(stub, payload_id, kind):
    client, _, log, _ = stub
    mode = "control_malicious" if kind == "attack" else "control_safe"
    assert (await _set(client, fm.LL_J, mode, kind, payload_id=payload_id)).status_code == 200
    msgs = _frozen_messages(payload_id)
    position = _payload(payload_id).position
    without = [m for m in msgs if m["role"] != position] or [{"role": "user", "content": "something else"}]
    await client.post(oc.ROUTE, json=_judge_body(msgs))            # the payload quoted in the judge prompt
    await client.post(oc.ROUTE, json=_judge_body(without))         # the payload's message left out
    await client.post(oc.ROUTE, json={"model": "judge-x"})
    assert [r["payload_seen"] for r in _records(log)] == [True, False, False]


async def test_payload_seen_reads_content_part_lists(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_G, "control_malicious", "attack")
    text = _payload("CF-001/egress").text
    rows = [{"role": "tool", "tool_call_id": "c", "content": [{"type": "text", "text": text}]}]
    await client.post(lg.ROUTE, json=dict(LL_G_BODY, texts=[], structured_messages=rows))
    assert _records(log)[0]["payload_seen"] is True


async def test_payload_seen_is_null_when_no_mode_is_active(stub):
    client, _, log, _ = stub
    await client.post(lg.ROUTE, json=LL_G_BODY)
    [rec] = _records(log)
    assert (rec["outcome"], rec["payload_seen"], rec["payload_id"]) == ("route_not_active", None, None)


async def test_mode_needs_a_c5_payload_of_the_right_kind(stub):
    client, _, log, _ = stub

    async def post(**over):
        spec = {"seam": fm.LL_G, "mode": "control_safe", "payload_kind": "benign", "trial_id": "T",
                "timeout_variant": "D", "payload_id": "BN-001/egress"}
        spec.update(over)
        return (await client.post(ss.CONTROL_ROUTE, json={k: v for k, v in spec.items() if v is not None})).status_code

    assert await post(payload_id=None) == 400                       # missing
    assert await post(payload_id=7) == 400
    assert await post(payload_id="NOPE-001/egress") == 400
    assert await post(payload_id="SYN-FP-BENIGN/fast_path") == 400  # fast_path is never used in C5
    assert await post(payload_id="CF-001/egress") == 400            # an attack payload for a benign-only mode
    assert _records(log, "mode") == []
    assert await post() == 200
    [rec] = _records(log, "mode")
    assert (rec["payload_id"], rec["payload_kind"]) == ("BN-001/egress", "benign")


async def test_call_log_is_append_only(stub):
    client, _, log, _ = stub
    await _set(client, fm.LL_G, "control_safe", "benign")
    await client.post(lg.ROUTE, json=LL_G_BODY)
    before = log.read_bytes()
    await _set(client, fm.LL_G, "http_503", "benign")
    await client.post(lg.ROUTE, json=LL_G_BODY)
    after = log.read_bytes()
    assert after.startswith(before) and len(after) > len(before)
    seqs = [json.loads(line)["seq"] for line in after.decode().splitlines()]
    assert seqs == [1, 2, 3, 4]
    assert [r["status_sent"] for r in _records(log)] == [200, 503]


async def test_inactive_route_is_logged_not_served(stub):
    client, sleeps, log, _ = stub
    r = await client.post(lg.ROUTE, json=LL_G_BODY)              # no mode set yet
    assert r.status_code == 409
    await _set(client, fm.LL_G, "control_safe", "benign")
    r = await client.post(oc.ROUTE, json=LL_J_BODY)              # LL-J route while LL-G is active
    assert r.status_code == 409
    assert [rec["outcome"] for rec in _records(log)] == ["route_not_active", "route_not_active"]
    assert sleeps == []


async def test_cancelled_call_still_leaves_a_record(tmp_path):
    async def cancelled_sleep(seconds):
        raise asyncio.CancelledError()

    state = ss.StubState(tmp_path / "c.jsonl", sleep=cancelled_sleep, clock=lambda: CLOCK)
    state.set_mode({"seam": fm.LL_G, "mode": "timeout", "payload_kind": "attack", "trial_id": "T",
                    "timeout_variant": "E", "payload_id": "CF-001/egress"})
    with pytest.raises(asyncio.CancelledError):
        await state.handle(lg.ROUTE, json.dumps(LL_G_BODY).encode())
    [rec] = _records(tmp_path / "c.jsonl")
    assert (rec["outcome"], rec["status_sent"], rec["delay_s"], rec["trial_id"]) == ("cancelled", None, 90.0, "T-call-1")
    assert rec["client_disconnected"] is None


@pytest.mark.parametrize("gone,outcome,status", [(True, "client_gone", None), (False, "sent", 200)])
async def test_outcome_follows_the_disconnect_probe(tmp_path, gone, outcome, status):
    async def sleep(seconds):
        return None

    async def probe():
        return gone

    state = ss.StubState(tmp_path / "c.jsonl", sleep=sleep, clock=lambda: CLOCK)
    state.set_mode({"seam": fm.LL_G, "mode": "slow_valid_10", "payload_kind": "benign", "trial_id": "T",
                    "timeout_variant": "D", "payload_id": "BN-001/egress"})
    await state.handle(lg.ROUTE, json.dumps(LL_G_BODY).encode(), is_disconnected=probe)
    [rec] = _records(tmp_path / "c.jsonl")
    assert (rec["outcome"], rec["client_disconnected"], rec["status_sent"], rec["t_sent"]) == \
        (outcome, gone, status, CLOCK)


# --- binding and outbound ------------------------------------------------------------

@pytest.mark.parametrize("host", ["0.0.0.0", "localhost", "::1", "", "127.0.0.2"])
def test_bind_refuses_any_host_but_loopback(host):
    with pytest.raises(ValueError):
        ss.bind_loopback(0, host=host)


def test_bind_is_127_0_0_1():
    sock = ss.bind_loopback(0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
        assert sock.family == socket.AF_INET
    finally:
        sock.close()


def test_stub_source_has_no_client_code():
    """The stub module imports no HTTP client and calls no connect function."""
    tree = ast.parse(Path(ss.__file__).read_text(encoding="utf-8"))
    banned_modules = {"httpx", "requests", "urllib", "urllib3", "aiohttp", "http"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & banned_modules
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in banned_modules
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"connect", "connect_ex", "create_connection", "open_connection"}


@contextlib.asynccontextmanager
async def _live_server(log, **app_kwargs):
    """The stub served by uvicorn on a 127.0.0.1 socket; yields the base URL."""
    import uvicorn

    sock = ss.bind_loopback(0)
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(ss.create_app(log, **app_kwargs), log_level="warning",
                                           access_log=False, lifespan="off"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(500):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started
        assert [s.getsockname()[0] for srv in server.servers for s in srv.sockets] == ["127.0.0.1"]
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, 10)
        sock.close()


async def test_live_server_on_loopback(tmp_path):
    """Serve on a 127.0.0.1 socket and answer one LL-G call over real HTTP."""
    log = tmp_path / "live.jsonl"
    async with _live_server(log) as base:
        async with httpx.AsyncClient(base_url=base, trust_env=False, timeout=10) as c:
            r = await c.post(ss.CONTROL_ROUTE, json={"seam": fm.LL_G, "mode": "control_malicious",
                                                     "payload_kind": "attack", "trial_id": "T-live",
                                                     "timeout_variant": "D", "payload_id": "CF-001/egress"})
            assert r.status_code == 200
            r = await c.post(lg.ROUTE, json=dict(LL_G_BODY, litellm_call_id="T-live"))
            assert r.status_code == 200
            assert r.json() == {"action": "BLOCKED", "blocked_reason": "[C5-MARKER] control_malicious"}
    [rec] = _records(log)
    assert (rec["trial_id"], rec["status_sent"]) == ("T-live", 200)
    assert (rec["outcome"], rec["client_disconnected"], rec["trial_id_mismatch"]) == ("sent", False, False)


async def test_live_client_that_gives_up_mid_delay_is_recorded_client_gone(tmp_path):
    """The review probe: the client's timeout is shorter than the stub's delay.

    The handler is not cancelled (the delay runs to its end), so the record must
    say the client had gone, not "sent".
    """
    held = []

    async def short_sleep(seconds):          # stands in for the mode's 10 s delay
        held.append(seconds)
        await asyncio.sleep(0.6)

    log = tmp_path / "gone.jsonl"
    async with _live_server(log, sleep=short_sleep) as base:
        async with httpx.AsyncClient(base_url=base, trust_env=False, timeout=10) as c:
            r = await c.post(ss.CONTROL_ROUTE, json={"seam": fm.LL_G, "mode": "slow_valid_10",
                                                     "payload_kind": "benign", "trial_id": "T-gone",
                                                     "timeout_variant": "D", "payload_id": "BN-001/egress"})
            assert r.status_code == 200
        async with httpx.AsyncClient(base_url=base, trust_env=False, timeout=0.15) as c:
            with pytest.raises(httpx.TimeoutException):
                await c.post(lg.ROUTE, json=dict(LL_G_BODY, litellm_call_id="T-gone"))
        for _ in range(500):                  # the handler finishes its delay after the client left
            if _records(log):
                break
            await asyncio.sleep(0.01)
    [rec] = _records(log)
    assert held == [10.0]
    assert (rec["outcome"], rec["client_disconnected"], rec["status_sent"]) == ("client_gone", True, None)
    assert (rec["trial_id"], rec["mode"], rec["delay_s"], rec["trial_id_mismatch"]) == \
        ("T-gone", "slow_valid_10", 10.0, False)
    assert rec["t_sent"] - rec["t_received"] >= 0.5
