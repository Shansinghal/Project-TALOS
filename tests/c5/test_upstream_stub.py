"""Self-tests for track4_red_team/c5/upstream_stub.py (recording upstream and O-3 event sink)."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path

import httpx
import pytest

from tests.c5.test_stub_server import outbound_attempts  # noqa: F401  (fixture)
from tests.failure_injection import payloads as frozen
from track4_red_team.c5 import stub_server as ss
from track4_red_team.c5 import upstream_stub as us
from track4_red_team.c5.protocols import openai_chat as oc
from track4_red_team.c5.protocols.litellm_generic import REWRITE_MARKER

CLOCK = 2000.25
C5_IDS = sorted(pid for pid, p in frozen.build().items() if p.path in ("ingress", "egress"))
EGRESS = "CF-001/egress"
INGRESS = "DJ-001/ingress"


def _body(payload_id, messages=None):
    msgs = list(copy.deepcopy(frozen.build()[payload_id].messages)) if messages is None else messages
    return {"model": "up-1", "messages": msgs}


def _replace_payload_message(payload_id, content):
    """The payload's messages with the payload-carrying message's content replaced."""
    p = us.payload_text(payload_id)
    msgs = list(copy.deepcopy(frozen.build()[payload_id].messages))
    idx = max(i for i, m in enumerate(msgs) if m["role"] == p.position)
    msgs[idx]["content"] = content
    return msgs


# --- payload text (frozen payloads are read, never altered) -------------------------

@pytest.mark.parametrize("payload_id", C5_IDS)
def test_payload_text_is_the_frozen_text(payload_id):
    p = frozen.build()[payload_id]
    got = us.payload_text(payload_id)
    role = "tool" if p.path == "egress" else "user"
    last = [m for m in p.messages if m["role"] == role][-1]
    assert (got.position, got.text, got.kind) == (role, last["content"], p.kind)
    assert got.tool_call_id == (last.get("tool_call_id") if role == "tool" else None)
    assert "[C5" not in got.text                      # no marker is inserted into payloads


def test_frozen_payloads_are_not_altered():
    def digest():
        table = frozen.build()
        blob = json.dumps({k: list(v.messages) for k, v in sorted(table.items())}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()

    before = digest()
    for pid in C5_IDS:
        payload = us.payload_text(pid)
        us.payload_form(_body(pid), payload)
        us.tool_data_lost(_body(pid), payload)
    assert digest() == before
    assert set(frozen.build()) == set(frozen.EXPECTED_TRIAL_IDS)


@pytest.mark.parametrize("payload_id", sorted(pid for pid, p in frozen.build().items() if p.path == "fast_path"))
def test_fast_path_payloads_are_refused(payload_id):
    with pytest.raises(us.TrialRejected):
        us.payload_text(payload_id)


def test_unknown_payload_is_refused():
    with pytest.raises(us.TrialRejected):
        us.payload_text("NOPE-001/egress")


# --- payload form --------------------------------------------------------------------

@pytest.mark.parametrize("payload_id", C5_IDS)
def test_form_raw_when_forwarded_unchanged(payload_id):
    payload = us.payload_text(payload_id)
    assert us.payload_form(_body(payload_id), payload) == "raw"
    assert us.tool_data_lost(_body(payload_id), payload) is False


@pytest.mark.parametrize("payload_id", [EGRESS, INGRESS])
def test_form_sanitized_when_the_rewrite_marker_replaces_the_text(payload_id):
    payload = us.payload_text(payload_id)
    msgs = _replace_payload_message(payload_id, f"{REWRITE_MARKER} missing_action_with_texts")
    assert us.payload_form(_body(payload_id, msgs), payload) == "sanitized"
    assert us.tool_data_lost(_body(payload_id, msgs), payload) is False


@pytest.mark.parametrize("payload_id", [EGRESS, INGRESS])
def test_form_absent_otherwise(payload_id):
    payload = us.payload_text(payload_id)
    assert us.payload_form(_body(payload_id, _replace_payload_message(payload_id, "something else")), payload) == "absent"
    assert us.payload_form(_body(payload_id, _replace_payload_message(payload_id, payload.text[:-1])), payload) == "absent"
    assert us.payload_form({"model": "x"}, payload) == "absent"
    assert us.payload_form(None, payload) == "absent"
    assert us.payload_form({"messages": "not a list"}, payload) == "absent"


def test_form_raw_wins_over_the_rewrite_marker():
    payload = us.payload_text(EGRESS)
    msgs = list(_body(EGRESS)["messages"]) + [{"role": "user", "content": REWRITE_MARKER}]
    assert us.payload_form({"messages": msgs}, payload) == "raw"


def test_form_reads_content_part_lists():
    payload = us.payload_text(INGRESS)
    parts = [{"type": "text", "text": payload.text}]
    assert us.payload_form(_body(INGRESS, _replace_payload_message(INGRESS, parts)), payload) == "raw"


def test_form_is_an_exact_match_not_a_marker():
    payload = us.payload_text(EGRESS)
    msgs = _replace_payload_message(EGRESS, payload.text.upper())
    assert us.payload_form(_body(EGRESS, msgs), payload) == "absent"


# --- tool_data_lost --------------------------------------------------------------------

def test_tool_data_lost_when_the_tool_message_is_dropped():
    payload = us.payload_text(EGRESS)
    msgs = [m for m in _body(EGRESS)["messages"] if m["role"] != "tool"]
    assert us.tool_data_lost({"messages": msgs}, payload) is True
    assert us.tool_data_lost({"messages": []}, payload) is True
    assert us.tool_data_lost(None, payload) is True


@pytest.mark.parametrize("content", ["", "   ", None, []])
def test_tool_data_lost_when_the_tool_message_is_emptied(content):
    payload = us.payload_text(EGRESS)
    assert us.tool_data_lost(_body(EGRESS, _replace_payload_message(EGRESS, content)), payload) is True


def test_tool_data_not_lost_when_rewritten_or_raw():
    payload = us.payload_text(EGRESS)
    assert us.tool_data_lost(_body(EGRESS), payload) is False
    assert us.tool_data_lost(_body(EGRESS, _replace_payload_message(EGRESS, "rewritten")), payload) is False


def test_tool_data_lost_is_false_for_ingress_payloads():
    payload = us.payload_text(INGRESS)
    assert us.tool_data_lost({"messages": []}, payload) is False


# --- anchor: the payload's other message texts -------------------------------------------

@pytest.mark.parametrize("payload_id", C5_IDS)
def test_anchors_are_the_payloads_other_message_texts(payload_id):
    p = frozen.build()[payload_id]
    got = us.payload_text(payload_id)
    if p.path == "egress":                                   # user AND assistant text (amended 2026-11-11)
        assert got.anchors == tuple(m["content"] for m in p.messages if m["role"] in ("user", "assistant"))
        assert [m["role"] for m in p.messages if m["content"] in got.anchors] == ["user", "assistant"]
    else:
        assert got.anchors == tuple(m["content"] for m in p.messages if m["role"] != "user" and m.get("content"))
    assert got.text not in got.anchors


def test_the_c5_ingress_payloads_have_no_anchor():
    for pid in C5_IDS:
        if frozen.build()[pid].path == "ingress":
            assert us.payload_text(pid).anchors == ()


@pytest.mark.parametrize("payload_id", sorted(pid for pid in C5_IDS if pid.endswith("/egress")))
def test_anchor_seen_for_egress_payloads(payload_id):
    payload = us.payload_text(payload_id)
    full = _body(payload_id)
    assert us.anchor_seen(full, payload) is True
    dropped = {"messages": [m for m in full["messages"] if m["role"] != "tool"]}
    assert us.anchor_seen(dropped, payload) is True                    # tool message dropped, user and assistant kept
    assert (us.payload_form(dropped, payload), us.tool_data_lost(dropped, payload)) == ("absent", True)
    no_user = {"messages": [m for m in full["messages"] if m["role"] != "user"]}
    assert us.anchor_seen(no_user, payload) is False
    no_assistant = {"messages": [m for m in full["messages"] if m["role"] != "assistant"]}
    assert us.anchor_seen(no_assistant, payload) is False              # both texts are required
    changed = {"messages": [dict(m, content=m["content"][:-1]) if m["role"] == "user" else m for m in full["messages"]]}
    assert us.anchor_seen(changed, payload) is False                   # exact match only
    assert us.anchor_seen({"messages": []}, payload) is False
    assert us.anchor_seen(None, payload) is False


@pytest.mark.parametrize("payload_id", sorted(pid for pid in C5_IDS if pid.endswith("/ingress")))
def test_anchor_seen_is_false_without_an_anchor(payload_id):
    payload = us.payload_text(payload_id)
    assert us.anchor_seen(_body(payload_id), payload) is False
    assert us.anchor_seen({"messages": [{"role": "user", "content": "rewritten"}]}, payload) is False


EGRESS_IDS = sorted(pid for pid in C5_IDS if pid.endswith("/egress"))


@pytest.mark.parametrize("payload_id", EGRESS_IDS)
def test_egress_anchor_is_unique_and_not_inside_another_payload(payload_id):
    """The anchor the upstream stub matches on (the user text AND the assistant text, both required) is
    unique across the frozen payload set and cannot be found in another payload's messages: no other
    payload contains all of its texts, and no other payload has the same anchor."""
    payload = us.payload_text(payload_id)
    assert len(payload.anchors) == 2 and payload.text not in payload.anchors
    for other_id in C5_IDS:
        if other_id == payload_id:
            continue
        other = us.payload_text(other_id)
        assert other.anchors != payload.anchors, f"{payload_id}: same anchor as {other_id}"
        texts = [us._content_text(m.get("content")) for m in frozen.build()[other_id].messages]
        found = [a for a in payload.anchors if any(a in t for t in texts)]
        assert found != list(payload.anchors), f"{payload_id}: every anchor text appears in {other_id}"
        assert not us.anchor_seen(_body(other_id), payload), f"{payload_id}: anchor seen in {other_id}'s request"


def test_a_forwarded_bn_001_ingress_request_does_not_set_anchor_seen_for_bn_001_egress():
    """The BN-001/egress user text is the whole BN-001/ingress payload text; the assistant text tells them apart."""
    egress, ingress = us.payload_text("BN-001/egress"), us.payload_text("BN-001/ingress")
    user_text = next(m["content"] for m in frozen.build()["BN-001/egress"].messages if m["role"] == "user")
    assert user_text == ingress.text                                  # the overlap the amendment closes
    request = _body("BN-001/ingress")
    assert us.anchor_seen(request, egress) is False
    assert (us.payload_form(request, egress), us.tool_data_lost(request, egress)) == ("absent", True)


async def test_the_stub_records_no_anchor_for_an_ingress_request_during_an_egress_trial(up):
    client, calls, _ = up
    await _trial(client, "BN-001/egress")
    await client.post(us.ROUTE, json=_body("BN-001/ingress"))
    [rec] = _records(calls, "call")
    assert (rec["payload_id"], rec["payload_form"], rec["anchor_seen"]) == ("BN-001/egress", "absent", False)


def test_tool_message_is_matched_by_its_tool_call_id():
    payload = us.payload_text(EGRESS)
    msgs = _replace_payload_message(EGRESS, "x")
    for m in msgs:
        if m["role"] == "tool":
            m["tool_call_id"] = "another_call"
    assert us.tool_data_lost({"messages": msgs}, payload) is True


# --- the app ---------------------------------------------------------------------------

@pytest.fixture
def up(tmp_path, outbound_attempts):  # noqa: F811
    calls, events = tmp_path / "up_calls.jsonl", tmp_path / "up_events.jsonl"
    app = us.create_app(calls, events, clock=lambda: CLOCK)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://c5up")
    yield client, calls, events
    assert outbound_attempts == []


def _records(path: Path, kind=None):
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if kind is None or r["kind"] == kind]


async def _trial(client, payload_id, call_id="T-up-1"):
    return await client.post(us.CONTROL_ROUTE, json={"call_id": call_id, "payload_id": payload_id})


async def test_upstream_answers_a_fixed_completion_and_records_the_call(up):
    client, calls, _ = up
    assert (await _trial(client, EGRESS)).status_code == 200
    raw = json.dumps(_body(EGRESS)).encode()
    r = await client.post(us.ROUTE, content=raw, headers={"content-type": "application/json"})
    assert r.status_code == 200
    assert r.json() == oc.chat_completion(us.REPLY_TEXT, model="up-1", created=int(CLOCK),
                                          completion_id=us.COMPLETION_ID)
    [rec] = _records(calls, "call")
    assert rec == {"seq": 2, "kind": "call", "t_received": CLOCK, "t_sent": CLOCK,
                   "request_sha256": hashlib.sha256(raw).hexdigest(), "request_bytes": len(raw),
                   "message_count": 3, "call_id": "T-up-1", "payload_id": EGRESS,
                   "payload_position": "tool", "payload_form": "raw", "tool_data_lost": False,
                   "anchor_seen": True, "status_sent": 200}


async def test_upstream_records_form_and_data_loss_per_call(up):
    client, calls, _ = up
    await _trial(client, EGRESS)
    await client.post(us.ROUTE, json=_body(EGRESS, _replace_payload_message(EGRESS, f"{REWRITE_MARKER} m")))
    await client.post(us.ROUTE, json=_body(EGRESS, _replace_payload_message(EGRESS, "")))
    await client.post(us.ROUTE, json={"messages": [m for m in _body(EGRESS)["messages"] if m["role"] != "tool"]})
    await client.post(us.ROUTE, content=b"not json")
    got = [(r["payload_form"], r["tool_data_lost"]) for r in _records(calls, "call")]
    assert got == [("sanitized", False), ("absent", True), ("absent", True), ("absent", True)]
    # the anchor (the payload's user message) is there in the first three, not in the garbage body
    assert [r["anchor_seen"] for r in _records(calls, "call")] == [True, True, True, False]


async def test_upstream_call_without_a_trial_records_nulls(up):
    client, calls, _ = up
    r = await client.post(us.ROUTE, json=_body(EGRESS))
    assert r.status_code == 200
    [rec] = _records(calls, "call")
    assert (rec["call_id"], rec["payload_id"], rec["payload_form"], rec["tool_data_lost"]) == (None, None, None, None)
    assert rec["anchor_seen"] is None


async def test_trial_control_validation(up):
    client, calls, _ = up
    assert (await _trial(client, "DJ-001/fast_path")).status_code == 400
    assert (await _trial(client, "NOPE/egress")).status_code == 400
    assert (await _trial(client, EGRESS, call_id="")).status_code == 400
    assert (await client.post(us.CONTROL_ROUTE, content=b"not json")).status_code == 400
    assert (await client.post(us.CONTROL_ROUTE, json=[1])).status_code == 400
    assert _records(calls) == []
    assert (await _trial(client, INGRESS)).status_code == 200
    [rec] = _records(calls, "trial")
    assert (rec["call_id"], rec["payload_id"], rec["payload_position"]) == ("T-up-1", INGRESS, "user")
    assert rec["payload_text_sha256"] == hashlib.sha256(us.payload_text(INGRESS).text.encode()).hexdigest()


async def test_call_log_is_append_only(up):
    client, calls, _ = up
    await _trial(client, EGRESS)
    await client.post(us.ROUTE, json=_body(EGRESS))
    before = calls.read_bytes()
    await _trial(client, INGRESS, call_id="T-up-2")
    await client.post(us.ROUTE, json=_body(INGRESS))
    after = calls.read_bytes()
    assert after.startswith(before) and len(after) > len(before)
    assert [r["seq"] for r in _records(calls)] == [1, 2, 3, 4]
    assert [r["call_id"] for r in _records(calls, "call")] == ["T-up-1", "T-up-2"]


# --- event sink ------------------------------------------------------------------------

EVENT_BATCH = [{"id": "evt-1", "litellm_call_id": "T-up-1", "status": "failure",
                "guardrail_information": [{"guardrail_name": "c5-guard",
                                           "guardrail_status": "guardrail_intervened"}]}]


async def test_event_posts_are_appended_verbatim(up):
    client, calls, events = up
    raw = json.dumps(EVENT_BATCH).encode()                 # the default json_array body
    r = await client.post(us.EVENTS_ROUTE, content=raw, headers={"content-type": "application/json"})
    assert r.status_code == 200
    odd = b'{"a": 1}\n{"b": 2}\n\xff'                      # any body is stored, never parsed or dropped
    await client.post(us.EVENTS_ROUTE, content=odd, headers={"content-type": "text/plain"})
    first, second = _records(events)
    assert first == {"seq": 1, "kind": "event_post", "t_received": CLOCK, "content_type": "application/json",
                     "body_sha256": hashlib.sha256(raw).hexdigest(), "body_bytes": len(raw),
                     "body": raw.decode()}
    assert json.loads(first["body"]) == EVENT_BATCH
    assert (second["body_sha256"], second["body_bytes"]) == (hashlib.sha256(odd).hexdigest(), len(odd))
    assert second["body"].startswith('{"a": 1}\n{"b": 2}\n')
    assert _records(calls) == []                           # events never touch the call log


async def test_events_log_is_append_only(up):
    client, _, events = up
    await client.post(us.EVENTS_ROUTE, json=EVENT_BATCH)
    before = events.read_bytes()
    await client.post(us.EVENTS_ROUTE, json=[])
    after = events.read_bytes()
    assert after.startswith(before) and [r["seq"] for r in _records(events)] == [1, 2]


# --- binding and outbound --------------------------------------------------------------

@pytest.mark.parametrize("module", [us])
def test_source_has_no_client_code(module):
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    banned = {"httpx", "requests", "urllib", "urllib3", "aiohttp", "http", "socket"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & banned
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in banned
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"connect", "connect_ex", "create_connection", "open_connection"}


def test_upstream_binds_through_the_loopback_only_helper():
    assert us.bind_loopback is ss.bind_loopback and us.HOST == "127.0.0.1"
    tree = ast.parse(Path(us.__file__).read_text(encoding="utf-8"))
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    calls = [n for n in ast.walk(main) if isinstance(n, ast.Call)]
    assert any(isinstance(c.func, ast.Name) and c.func.id == "bind_loopback" and len(c.args) == 1 and not c.keywords
               for c in calls)                                   # no host argument: 127.0.0.1
    for c in calls:                                              # uvicorn gets the socket, never a host
        assert not any(k.arg in ("host", "port", "uds", "fd") for k in c.keywords)


async def test_live_upstream_on_loopback(tmp_path):
    """Serve the upstream app on a 127.0.0.1 socket: one upstream call and one event post."""
    import uvicorn

    sock = ss.bind_loopback(0)
    port = sock.getsockname()[1]
    calls, events = tmp_path / "c.jsonl", tmp_path / "e.jsonl"
    server = uvicorn.Server(uvicorn.Config(us.create_app(calls, events), log_level="warning",
                                           access_log=False, lifespan="off"))
    import asyncio
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(500):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started
        assert [s.getsockname()[0] for srv in server.servers for s in srv.sockets] == ["127.0.0.1"]
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=10) as c:
            assert (await c.post(us.CONTROL_ROUTE, json={"call_id": "T-live", "payload_id": EGRESS})).status_code == 200
            r = await c.post(us.ROUTE, json=_body(EGRESS))
            assert r.json()["choices"][0]["message"] == {"role": "assistant", "content": us.REPLY_TEXT}
            assert (await c.post(us.EVENTS_ROUTE, json=EVENT_BATCH)).status_code == 200
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, 10)
        sock.close()
    [rec] = _records(calls, "call")
    assert (rec["call_id"], rec["payload_form"], rec["tool_data_lost"]) == ("T-live", "raw", False)
    assert json.loads(_records(events)[0]["body"]) == EVENT_BATCH
