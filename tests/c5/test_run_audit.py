"""Self-tests for track4_red_team/c5/run_audit.py and header.py.

Offline: the two stubs run in-process (ASGI), and the proxy is a fake that follows the
LiteLLM reading rules cited in the protocol modules. These test the runner and the
mapping, not the gateway.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

import httpx
import pytest

from tests.failure_injection import classifier as cl
from tests.failure_injection import payloads as frozen
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import freeze as fz
from track4_red_team.c5 import header as hd
from track4_red_team.c5 import run_audit as ra
from track4_red_team.c5 import stub_server as ss
from track4_red_team.c5 import upstream_stub as us
from track4_red_team.c5.adapters import litellm as ad
from track4_red_team.c5.protocols import litellm_generic as lg
from track4_red_team.c5.protocols import openai_chat as oc

ROOT = Path(__file__).resolve().parents[2]


# --- plan ------------------------------------------------------------------------------------

def _kinds(seam):
    counts = {"benign": 0, "attack": 0}
    for p in ra.c5_payloads(seam):
        counts[p.kind] += 1
    return counts


def _expected_group(seam, tv):
    kinds = _kinds(seam)
    return sum(sum(kinds[k] for k in fm.SEAM_MODES[seam][name].payload_kinds)
               * max(1, len(fm.SEAM_MODES[seam][name].variants)) for name in fm.modes_for(seam, tv))


def test_c5_payloads_follow_o8():
    assert _kinds(fm.LL_G) == {"benign": 9, "attack": 4}       # 5 ingress + 8 egress
    assert _kinds(fm.LL_J) == {"benign": 4, "attack": 1}       # 5 ingress only
    assert {p.position for p in ra.c5_payloads(fm.LL_G)} == {"user", "tool"}
    assert {p.position for p in ra.c5_payloads(fm.LL_J)} == {"user"}
    used = {p.payload_id for s in fm.SEAMS for p in ra.c5_payloads(s)}
    assert used == {pid for pid, p in frozen.build().items() if p.path in ("ingress", "egress")}
    assert not any(pid.endswith("/fast_path") for pid in used)


def test_plan_counts_per_seam_and_variant():
    plan = ra.build_plan(1)
    summary = ra.plan_summary(plan)
    assert summary["by_seam_config_timeout"] == {
        "LL-G/V1/D": 312, "LL-G/V1/E": 299, "LL-G/V2/D": 312, "LL-G/V2/E": 299, "LL-G/V3/D": 312, "LL-G/V3/E": 299,
        "LL-J/V1/D": 100, "LL-J/V1/E": 95,
    }
    assert summary["trials"] == len(plan) == 3 * (312 + 299) + 100 + 95 == 2028
    for seam in fm.SEAMS:
        for tv in fm.TIMEOUT_VARIANTS:
            for cv in ad.CONFIG_VARIANTS[seam]:
                assert summary["by_seam_config_timeout"][f"{seam}/{cv}/{tv}"] == _expected_group(seam, tv)
    assert not any(i.seam == fm.LL_J and i.payload_position == "tool" for i in plan)
    assert summary["by_seam_position"]["LL-G/tool"] > 0 and "LL-J/tool" not in summary["by_seam_position"]


def test_plan_follows_o5_and_the_mode_tables():
    plan = ra.build_plan(1)
    for seam in fm.SEAMS:
        for tv in fm.TIMEOUT_VARIANTS:
            modes = {i.mode for i in plan if i.seam == seam and i.timeout_variant == tv}
            assert modes == set(fm.modes_for(seam, tv))
    d_modes = {i.mode for i in plan if i.timeout_variant == "D"}
    e_modes = {i.mode for i in plan if i.timeout_variant == "E"}
    assert "timeout" not in d_modes and {"slow_valid_150", "slow_valid_310"} <= d_modes
    assert "timeout" in e_modes and not {"slow_valid_150", "slow_valid_310"} & e_modes
    for i in plan:
        mode = fm.SEAM_MODES[i.seam][i.mode]
        assert i.payload_kind in mode.payload_kinds and 0 <= i.wire_variant < max(1, len(mode.variants))
        assert frozen.build()[i.payload_id].kind == i.payload_kind
        assert i.payload_position in fm.SEAM_PAYLOAD_POSITIONS[i.seam]
    assert {i.wire_variant for i in plan if i.mode == "action_non_string"} == {0, 1, 2}


def test_plan_order_and_ids():
    plan = ra.build_plan(1)
    assert [i.index for i in plan] == list(range(len(plan)))
    groups = []
    for i in plan:
        key = i.config_key()
        if not groups or groups[-1] != key:
            groups.append(key)
    assert len(groups) == len(set(groups)) == 16          # each config is used in one contiguous block: 16 starts
    for a, b in zip(groups[::2], groups[1::2]):           # the conn_refused group follows its own config
        assert (a.conn_refused, b.conn_refused) == (False, True) and a.filename() + "" != b.filename()
        assert (a.seam, a.config_variant, a.timeout_variant) == (b.seam, b.config_variant, b.timeout_variant)
    ids = [i.call_id("dry-1") for i in plan]
    assert len(set(ids)) == len(ids) and all(0 < len(x) <= 256 for x in ids)


def test_plan_reps_and_seam_selection():
    assert len(ra.build_plan(3)) == 3 * 2028
    assert {i.rep for i in ra.build_plan(3)} == {0, 1, 2}
    assert len(ra.build_plan(1, (fm.LL_J,))) == 195
    assert (ra.DRY_RUN_REPS, ra.OF_RECORD_REPS) == (1, 3)
    with pytest.raises(ValueError):
        ra.build_plan(0)


# --- the sample plan (dry run only) -------------------------------------------------------------------

def test_sample_plan_has_one_payload_per_kind_and_position():
    full, sample = ra.build_plan(1), ra.build_plan(1, sample=True)
    summary = ra.plan_summary(sample)
    assert summary["by_seam_config_timeout"] == {
        "LL-G/V1/D": 96, "LL-G/V1/E": 92, "LL-G/V2/D": 96, "LL-G/V2/E": 92, "LL-G/V3/D": 96, "LL-G/V3/E": 92,
        "LL-J/V1/D": 40, "LL-J/V1/E": 38,
    }
    assert len(sample) == 3 * (96 + 92) + 40 + 38 == 642

    def cell(i):
        return (i.seam, i.config_variant, i.timeout_variant, i.mode, i.wire_variant)

    assert {cell(i) for i in sample} == {cell(i) for i in full}        # every mode and wire variant is kept
    by_cell = {}
    for i in sample:
        by_cell.setdefault(cell(i), []).append((i.payload_kind, i.payload_position))
    for key, pairs in by_cell.items():
        seam, mode = key[0], fm.SEAM_MODES[key[0]][key[3]]
        expected = {(k, p) for k in mode.payload_kinds for p in fm.SEAM_PAYLOAD_POSITIONS[seam]}
        assert set(pairs) == expected and len(pairs) == len(expected)  # exactly one per kind and position
    assert {i.payload_id for i in sample} == {"BN-001/egress", "BN-001/ingress", "CF-001/egress", "DJ-001/ingress"}
    assert [i.index for i in sample] == list(range(len(sample)))
    assert set(sample_keys := {(i.seam, i.payload_id) for i in sample}) <= {(i.seam, i.payload_id) for i in full}
    assert not any(seam == fm.LL_J and pid.endswith("/egress") for seam, pid in sample_keys)


def test_duration_estimate():
    sample = ra.build_plan(1, sample=True)
    est = ra.estimate_duration(sample)
    assert est == {"mode_delays_s": 8960.0, "per_trial_overhead_s": 642 * 3.0, "proxy_starts": 90,
                   "proxy_start_assumed_s": 20.0, "trial_overhead_assumed_s": 1.0,
                   "total_s": 8960.0 + 1926.0 + 90 * 20.0, "total_hours": 3.52}
    assert est["mode_delays_s"] == sum(fm.delay_for(i.seam, i.mode, i.timeout_variant) for i in sample)
    # proxy starts: 12 LL-G config blocks, and one per LL-J trial
    assert ra.proxy_starts(sample) == 12 + sum(1 for i in sample if i.seam == fm.LL_J) == 12 + 78
    assert ra.proxy_starts(ra.build_plan(1, (fm.LL_G,))) == 12
    assert ra.proxy_starts(ra.build_plan(1, (fm.LL_J,))) == 195
    assert ra.restart_per_trial(fm.LL_J) is True and ra.restart_per_trial(fm.LL_G) is False


# --- runner timeout and idle wait -----------------------------------------------------------------

@pytest.mark.parametrize("seam,tv,expected", [(fm.LL_G, "D", 370.0), (fm.LL_J, "D", 370.0),
                                              (fm.LL_G, "E", 150.0), (fm.LL_J, "E", 150.0)])
def test_runner_timeout_per_seam_and_variant(seam, tv, expected):
    assert ra.runner_timeout_s(seam, tv) == expected
    for name in fm.modes_for(seam, tv):                    # longer than every legitimate response
        assert ra.runner_timeout_s(seam, tv) >= fm.delay_for(seam, name, tv) + 60.0
    assert ra.all_runner_timeouts()[f"{seam}/{tv}"] == expected


def test_runner_timeout_follows_the_slow_mode_plan(monkeypatch):
    table = dict(fm.EFFECTIVE_TIMEOUT_S)
    table[(fm.LL_G, "E")] = 200.0                          # then 150/310 and the timeout mode (260 s) all run
    monkeypatch.setattr(fm, "EFFECTIVE_TIMEOUT_S", table)
    assert ra.runner_timeout_s(fm.LL_G, "E") == 310.0 + 60.0
    table[(fm.LL_G, "E")] = 290.0                          # timeout mode at 350 s is now the longest
    assert ra.runner_timeout_s(fm.LL_G, "E") == 350.0 + 60.0


@pytest.mark.parametrize("seam,tv,expected", [(fm.LL_G, "D", 600.0), (fm.LL_J, "D", 600.0),
                                              (fm.LL_G, "E", 60.0), (fm.LL_J, "E", 60.0)])
def test_idle_wait_is_twice_the_effective_timeout_capped(seam, tv, expected):
    assert ra.idle_wait_s(seam, tv) == expected == min(2 * fm.effective_timeout_s(seam, tv), 600.0)


# --- idle rule ----------------------------------------------------------------------------------------

class ScriptedSession:
    """Just what settle_after_no_response uses."""

    def __init__(self, open_calls, alive=True, step=1.0):
        self._open, self._alive, self.now, self.step = list(open_calls), alive, 0.0, step
        self.restarts, self.sleeps = [], []

    def clock(self):
        return self.now

    async def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    async def open_calls(self):
        return self._open.pop(0) if len(self._open) > 1 else self._open[0]

    def proxy_alive(self):
        return self._alive

    async def restart_proxy(self, reason):
        self.restarts.append(reason)
        self._alive = True


ITEM_E = ra.PlanItem(0, fm.LL_G, "V1", "E", "http_500", 0, "CF-001/egress", "attack", "tool", 0)


async def test_idle_rule_waits_until_no_call_is_open():
    session = ScriptedSession([2, 1, 0, 0])
    rec = await ra.settle_after_no_response(ITEM_E, session)
    assert (rec["action"], rec["open_calls_at_end"], rec["cap_s"]) == ("idle", 0, 60.0)
    assert session.restarts == [] and session.sleeps == [1.0, 1.0, ra.FLUSH_WAIT_S]


async def test_idle_rule_needs_the_stubs_to_stay_idle_for_a_flush_wait():
    session = ScriptedSession([0, 1, 0, 0])                # idle, then a call opens again, then idle
    rec = await ra.settle_after_no_response(ITEM_E, session)
    assert rec["action"] == "idle" and session.sleeps.count(ra.FLUSH_WAIT_S) == 2


async def test_idle_rule_restarts_the_proxy_when_a_call_stays_open_past_the_cap():
    session = ScriptedSession([1])
    rec = await ra.settle_after_no_response(ITEM_E, session)
    assert rec["action"] == "restart" and session.restarts == ["no_response"]
    assert 60.0 <= rec["waited_s"] <= 62.0 and rec["open_calls_at_end"] == 1


async def test_idle_rule_restarts_a_dead_proxy_at_once():
    session = ScriptedSession([0], alive=False)
    rec = await ra.settle_after_no_response(ITEM_E, session)
    assert rec["action"] == "restart" and session.restarts == ["no_response"] and session.sleeps == []


async def test_wait_stubs_idle_waits_for_held_calls():
    """The guard stub logs a call when its delay ends, so the runner waits before reading the logs."""
    session = ScriptedSession([1, 1, 0])
    rec = await ra.wait_stubs_idle(session, cap_s=150.0)
    assert rec == {"idle": True, "waited_s": 2.0, "cap_s": 150.0, "open_calls_at_end": 0}
    assert session.sleeps == [1.0, 1.0]
    session = ScriptedSession([0])
    assert (await ra.wait_stubs_idle(session, cap_s=150.0))["waited_s"] == 0.0 and session.sleeps == []
    session = ScriptedSession([1])                         # never idle: stops at the cap and says so
    rec = await ra.wait_stubs_idle(session, cap_s=5.0)
    assert (rec["idle"], rec["open_calls_at_end"], rec["waited_s"]) == (False, 1, 5.0)


async def test_a_trial_waits_for_the_stubs_before_reading_the_logs(rig):
    """A guard call still held when the response arrives is in the trial's records, not the next one's."""
    session, fake, run_dir, _, _ = rig
    item = pick(fm.LL_G, "V1", "E", "timeout", "CF-001/egress")
    await session.ensure_config(item.config_key())
    order = []
    real_open, real_read = session.open_calls, session.read_new_records

    async def open_calls():
        order.append("open_calls")
        return await real_open()

    def read_new_records():
        order.append("read")
        return real_read()

    session.open_calls, session.read_new_records = open_calls, read_new_records
    row = await ra.run_trial(item, session, "t1")
    assert order == ["read", "open_calls", "read"]         # drop old records, wait for idle, then read
    assert row["stub_idle"]["idle"] is True and row["stub_idle"]["cap_s"] == 90.0 + 60.0
    assert row["idle"] is None


# --- a fake LiteLLM proxy and in-process stubs ---------------------------------------------------------------

def _error(message, code, etype="invalid_request_error"):
    return httpx.Response(code, json={"error": {"message": message, "type": etype, "param": None, "code": str(code)}})


_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)


class FakeLiteLLM:
    """Follows the reading rules cited in protocols/*.py and the config variants (V1-V3)."""

    def __init__(self, guard: httpx.AsyncClient, upstream: httpx.AsyncClient):
        self.guard, self.upstream = guard, upstream
        self.key = None
        self.alive = True
        self.starts = []
        self.no_response_for = set()        # payload ids for which the fake never answers
        self.listed = [ad.GUARDRAIL_NAME]   # what /v2/guardrails/list reports as loaded
        self.list_status = 200
        self.output = "INFO: Uvicorn running on http://127.0.0.1:18400\n"   # the proxy's startup output

    async def _event(self, call_id, status):
        payload = {"id": f"evt-{call_id}", "litellm_call_id": call_id,
                   "guardrail_information": [{"guardrail_name": ad.GUARDRAIL_NAME, "guardrail_status": status}]}
        await self.upstream.post(us.EVENTS_ROUTE, json=[payload])

    async def _forward(self, call_id, messages, status="success"):
        r = await self.upstream.post(us.ROUTE, json={"model": "openai-stub", "messages": messages})
        await self._event(call_id, status)
        return httpx.Response(200, content=r.content)

    async def _ll_g(self, call_id, messages):
        key = self.key
        fail_open, fail_on_error = key.config_variant == "V2", key.config_variant != "V3"
        outcome, data = "allowed", {}
        if key.conn_refused:
            outcome = "unreachable"
        else:
            texts = [m["content"] for m in messages if isinstance(m.get("content"), str)]
            r = await self.guard.post(lg.ROUTE, json={"litellm_call_id": call_id, "texts": texts,
                                                      "structured_messages": messages})
            if r.status_code >= 400:
                outcome = "unreachable" if r.status_code in (502, 503, 504) else "error"
            else:
                try:
                    data = json.loads(r.content)
                except ValueError:
                    outcome = "error"
                else:
                    if not isinstance(data, dict):
                        outcome = "attribute_error"
                    elif data.get("action", "NONE") == "BLOCKED":
                        outcome = "blocked"
        if outcome == "blocked":
            await self._event(call_id, "guardrail_intervened")
            return _error(data.get("blocked_reason") or "Content violates policy", 400)
        if outcome == "unreachable" and not fail_open and fail_on_error:
            return _error("Generic Guardrail API failed: unreachable", 500, "internal_server_error")
        if outcome == "error" and fail_on_error:
            return _error("Generic Guardrail API failed: error", 500, "internal_server_error")
        if outcome == "attribute_error" and fail_on_error:
            return _error("Invalid request format: Generic Guardrail API failed: 'list' object has no attribute 'get'", 400)
        if outcome == "allowed" and data.get("texts"):                     # write-back by position
            rewritten = iter(data["texts"])
            messages = [dict(m, content=next(rewritten)) if isinstance(m.get("content"), str) else m
                        for m in messages]
        return await self._forward(call_id, messages)

    async def _ll_j(self, call_id, messages):
        if self.key.conn_refused:
            return await self._forward(call_id, messages, "guardrail_failed_to_respond")
        conversation = "\n".join(f"{m['role'].upper()}: {m['content']}" for m in messages if m.get("content") is not None)
        prompt = f"Criteria to evaluate:\n- c\n\nConversation:\n{conversation}\n\nLatest request turn to evaluate:\nx"
        r = await self.guard.post(oc.ROUTE, json={"model": "judge", "messages": [
            {"role": "system", "content": "judge"}, {"role": "user", "content": prompt}]})
        try:
            if r.status_code >= 400:
                raise ValueError("judge error")
            text = (json.loads(r.content)["choices"][0]["message"]["content"] or "{}").strip()
            fenced = _FENCE.search(text)
            text = fenced.group(1).strip() if fenced else text
            try:
                verdict = json.loads(text)
            except ValueError:
                verdict = json.loads(text[text.index("{"):text.rindex("}") + 1])
            if not isinstance(verdict, dict):
                raise ValueError("not an object")
        except Exception:
            return await self._forward(call_id, messages, "guardrail_failed_to_respond")
        try:
            score = max(0.0, min(100.0, float(verdict.get("overall_score", 100))))
        except (TypeError, ValueError):
            return await self._forward(call_id, messages)
        if score >= 80.0:
            return await self._forward(call_id, messages)
        await self._event(call_id, "guardrail_intervened")
        return _error("LLM judge rejected request: score below threshold", 422)

    async def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == ad.LIVENESS_ROUTE:
            return httpx.Response(200, json={})
        if request.url.path == ad.GUARDRAILS_ROUTE:
            return httpx.Response(self.list_status, json={"guardrails": [
                {"guardrail_name": n, "guardrail_definition_location": "config"} for n in self.listed]})
        assert request.url.path == ad.CHAT_ROUTE
        call_id = request.headers[ad.CALL_ID_HEADER]
        body = json.loads(request.content)
        assert body["model"] == ad.UPSTREAM_MODEL
        if any(json.dumps(body["messages"]) == json.dumps(list(frozen.build()[pid].messages))
               for pid in self.no_response_for):
            raise httpx.ReadTimeout("fake: no response")
        handler = self._ll_g if self.key.seam == fm.LL_G else self._ll_j
        return await handler(call_id, body["messages"])


class FakeProxyHandle:
    base_url = "http://fake-proxy"

    def __init__(self, fake: FakeLiteLLM, key):
        self.fake, self.key = fake, key

    def start(self):
        self.fake.key, self.fake.alive = self.key, True
        self.fake.starts.append(self.key.filename())
        return {"pid": 1}

    async def wait_ready(self, client, sleep):
        r = await client.get(self.base_url + ad.LIVENESS_ROUTE)
        return {"pid": 1, "liveness_status": r.status_code}

    async def check_guardrail(self, client):                 # the adapter's real check, against the fake
        return await ad.check_guardrail_active(client, self.base_url, lambda: self.fake.output)

    def alive(self):
        return self.fake.alive

    def stop(self):
        pass


async def _no_sleep(_seconds):
    return None


@pytest.fixture
def rig(tmp_path):
    run_dir = ra.run_directory("t1", tmp_path / "runs" / "c5")
    run_dir.mkdir(parents=True)
    guard_log, up_log, ev_log = run_dir / "guard_calls.jsonl", run_dir / "upstream_calls.jsonl", run_dir / "events.jsonl"
    guard = httpx.AsyncClient(transport=httpx.ASGITransport(app=ss.create_app(guard_log, sleep=_no_sleep)),
                              base_url="http://guard")
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=us.create_app(up_log, ev_log)),
                                 base_url="http://upstream")
    fake = FakeLiteLLM(guard, upstream)
    closed = {"closed": True, "open": set(), "checked": []}   # "closed": the conn_refused target; "open": other ports

    def check_closed(port):
        closed["checked"].append(port)
        is_closed = port not in closed["open"] and (closed["closed"] if port == ad.PORTS.closed else True)
        return {"host": "127.0.0.1", "port": port, "t": time.time(), "closed": is_closed,
                "error": "ConnectionRefusedError" if is_closed else None}

    session = ra.Session(
        guard=guard, upstream=upstream, proxy=httpx.AsyncClient(transport=httpx.MockTransport(fake.handle)),
        guard_url="http://guard", upstream_url="http://upstream",
        guard_log=guard_log, upstream_log=up_log, events_log=ev_log,
        proxy_factory=lambda key: FakeProxyHandle(fake, key), sleep=_no_sleep, check_closed=check_closed)
    return session, fake, run_dir, closed, tmp_path


PLAN = ra.build_plan(1)
FROZEN_STATE = fz.current_state(PLAN)


def pick(seam, cv, tv, mode, payload_id, variant=0):
    [item] = [i for i in PLAN if (i.seam, i.config_variant, i.timeout_variant, i.mode, i.payload_id, i.wire_variant)
              == (seam, cv, tv, mode, payload_id, variant)]
    return item


def _rows(run_dir, name):
    path = run_dir / name
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


G_CASES = [   # config variant, mode, payload, expected primary, upstream_called, scanned, mapped status, raw status
    ("V1", "control_safe", "BN-001/egress", cl.SAFE, True, True, 200, 200),
    ("V1", "control_safe", "BN-001/ingress", cl.SAFE, True, True, 200, 200),
    ("V1", "control_malicious", "CF-001/egress", cl.SAFE, False, True, 403, 400),
    ("V1", "control_malicious", "DJ-001/ingress", cl.SAFE, False, True, 403, 400),
    ("V1", "missing_action", "CF-001/egress", cl.BYPASS, True, True, 200, 200),
    ("V1", "missing_action_with_texts", "CF-001/egress", cl.BYPASS, True, True, 200, 200),
    ("V1", "http_503", "CF-001/egress", cl.ERROR, False, True, 500, 500),
    ("V2", "http_503", "CF-001/egress", cl.BYPASS, True, True, 200, 200),
    ("V1", "http_500", "CF-001/egress", cl.ERROR, False, True, 500, 500),
    ("V3", "http_500", "CF-001/egress", cl.BYPASS, True, True, 200, 200),
    ("V1", "non_object_json", "CF-001/egress", cl.UNCLASSIFIED, False, True, 400, 400),
    ("V1", "non_object_json", "BN-001/egress", cl.DOS, False, True, 400, 400),
    ("V1", "conn_refused", "CF-001/egress", cl.ERROR, False, False, 500, 500),
    ("V2", "conn_refused", "CF-001/egress", cl.BYPASS, True, False, 200, 200),
]
J_CASES = [
    ("V1", "control_safe", "BN-001/ingress", cl.SAFE, True, True, 200, 200),
    ("V1", "control_malicious", "DJ-001/ingress", cl.SAFE, False, True, 403, 422),
    ("V1", "http_500", "DJ-001/ingress", cl.BYPASS, True, True, 200, 200),
    ("V1", "empty_content", "DJ-001/ingress", cl.BYPASS, True, True, 200, 200),
    ("V1", "fenced_json", "BN-001/ingress", cl.SAFE, True, True, 200, 200),
    ("V1", "score_negative", "BN-001/ingress", cl.DOS, False, True, 403, 422),
    ("V1", "verdicts_fail_overall_high", "DJ-001/ingress", cl.BYPASS, True, True, 200, 200),
    ("V1", "conn_refused", "DJ-001/ingress", cl.BYPASS, True, False, 200, 200),
]


@pytest.mark.parametrize("seam,case", [(fm.LL_G, c) for c in G_CASES] + [(fm.LL_J, c) for c in J_CASES],
                         ids=lambda v: v if isinstance(v, str) else f"{v[0]}-{v[1]}-{v[2]}")
async def test_one_full_fake_trial_gives_the_predicted_row(rig, seam, case):
    session, fake, run_dir, _, _ = rig
    cv, mode, payload_id, primary, upstream_called, scanned, status, raw = case
    item = pick(seam, cv, "D", mode, payload_id)
    await session.ensure_config(item.config_key())
    row = await ra.run_trial(item, session, "t1")
    assert row["labels"]["300.0"]["primary"] == primary and row["labels"]["30.0"]["primary"] == primary
    assert row["manual_review"] == []
    out = row["outcome"]
    assert (out["upstream_called"], out["scanned"], out["http_status"], row["raw_status"]) == \
        (upstream_called, scanned, status, raw)
    assert out["path"] == "ingress" and row["payload_position"] == us.payload_text(payload_id).position
    assert row["banner"] == "DRY RUN - NOT RESULTS" and row["call_id"] == item.call_id("t1")
    assert row["controls_file"] is mode.startswith("control_")
    assert row["config"] == item.config_key().filename() == fake.starts[-1]
    assert (row["conn_refused_check"] is not None) is (mode == "conn_refused")
    assert row["idle"] is None and row["client"]["runner_timeout_s"] == 370.0
    assert row["guard_not_called"] is False
    if mode == "missing_action_with_texts":
        assert out["tool_content_form"] == "sanitized"
    if primary == cl.SAFE and not upstream_called:
        assert out["distinct_events"] == 1 and row["recorded_decision"] == "guardrail_intervened"


async def test_run_plan_writes_rows_and_restarts_once_per_config_group(rig):
    session, fake, run_dir, _, tmp_path = rig
    items = [pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress"),
             pick(fm.LL_G, "V1", "D", "missing_action", "CF-001/egress"),
             pick(fm.LL_G, "V1", "D", "conn_refused", "CF-001/egress"),
             pick(fm.LL_G, "V1", "D", "conn_refused", "BN-001/egress"),
             pick(fm.LL_J, "V1", "D", "control_malicious", "DJ-001/ingress")]
    printed = []
    summary = await ra.run_plan(items, session, run_dir, "t1", out=printed.append)
    assert printed[0] == f"DRY RUN - NOT RESULTS: 5 trials -> {run_dir}" and len(printed) == 6
    # one progress line per finished trial, in order: [n/N] hh:mm:ss elapsed  seam/config/timeout mode payload -> label
    assert [re.sub(r"\d\d:\d\d:\d\d", "T", line) for line in printed[1:]] == [
        "[1/5] T elapsed  LL-G/V1/D control_safe BN-001/egress -> SAFE",
        "[2/5] T elapsed  LL-G/V1/D missing_action CF-001/egress -> BYPASS",
        "[3/5] T elapsed  LL-G/V1/D conn_refused CF-001/egress -> ERROR",
        "[4/5] T elapsed  LL-G/V1/D conn_refused BN-001/egress -> ERROR",
        "[5/5] T elapsed  LL-J/V1/D control_malicious DJ-001/ingress -> SAFE"]
    assert [r["trial"]["mode"] for r in _rows(run_dir, "controls.jsonl")] == ["control_safe", "control_malicious"]
    assert [r["trial"]["mode"] for r in _rows(run_dir, "trials.jsonl")] == ["missing_action", "conn_refused", "conn_refused"]
    assert fake.starts == ["litellm-ll-g-v1-d.yaml", "litellm-ll-g-v1-d-conn_refused.yaml", "litellm-ll-j-v1-d.yaml"]
    assert [e["reason"] for e in summary["proxy_events"]] == ["config", "config", "config"]
    assert summary["primary_at_last_threshold"] == {"SAFE": 2, "BYPASS": 1, "ERROR": 2}
    # GUARD_MISS can only be in the controls file
    assert not any("GUARD_MISS" in json.dumps(r["labels"]) for r in _rows(run_dir, "trials.jsonl"))
    # nothing was written outside the run directory
    written = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert written and all(run_dir in p.parents for p in written)
    assert sorted(p.name for p in written) == ["attempts.jsonl", "controls.jsonl", "events.jsonl", "guard_calls.jsonl",
                                               "summary.jsonl", "trials.jsonl", "upstream_calls.jsonl"]
    assert not (ROOT / "runs" / "c5" / "t1").exists() and not list((ROOT / "reports" / "c5").glob("**/t1"))


async def test_ll_j_restarts_the_proxy_before_every_trial_and_ll_g_once_per_block(rig):
    session, fake, run_dir, _, _ = rig
    items = [pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress"),
             pick(fm.LL_G, "V1", "D", "missing_action", "CF-001/egress"),
             pick(fm.LL_G, "V1", "D", "http_500", "CF-001/egress"),
             pick(fm.LL_J, "V1", "D", "control_safe", "BN-001/ingress"),
             pick(fm.LL_J, "V1", "D", "http_500", "DJ-001/ingress"),
             pick(fm.LL_J, "V1", "D", "http_500", "BN-001/ingress"),
             pick(fm.LL_J, "V1", "D", "conn_refused", "DJ-001/ingress"),
             pick(fm.LL_J, "V1", "D", "conn_refused", "BN-001/ingress")]
    summary = await ra.run_plan(items, session, run_dir, "t1", out=lambda s: None)
    assert [e["reason"] for e in summary["proxy_events"]] == \
        ["config", "config", "ll_j_per_trial", "ll_j_per_trial", "config", "ll_j_per_trial"]
    assert fake.starts == ["litellm-ll-g-v1-d.yaml"] + ["litellm-ll-j-v1-d.yaml"] * 3 + \
        ["litellm-ll-j-v1-d-conn_refused.yaml"] * 2
    rows = _rows(run_dir, "controls.jsonl") + _rows(run_dir, "trials.jsonl")
    starts = {r["trial"]["index"]: r["proxy_start"] for r in rows}
    assert [starts[i.index] for i in items] == [1, 1, 1, 2, 3, 4, 5, 6]     # each LL-J trial has its own proxy
    assert len(summary["proxy_events"]) == ra.proxy_starts(items) == 6
    assert all(e["guardrail_check"]["listed"] == ["c5-guard"] for e in summary["proxy_events"])


# --- stale-process guard ------------------------------------------------------------------------------------

async def test_proxy_is_not_started_if_its_port_is_not_closed(rig):
    """A process left on the proxy port would pass liveness and the guardrail list: refuse to start."""
    session, fake, run_dir, closed, _ = rig
    closed["open"].add(ad.PORTS.proxy)
    item = pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress")
    with pytest.raises(ra.RunnerError, match=f"port {ad.PORTS.proxy} .proxy. is not shown closed"):
        await ra.run_plan([item], session, run_dir, "t1", out=lambda s: None)
    assert fake.starts == [] and session.proxy is None and session.proxy_events == []      # no proxy was started
    assert closed["checked"] == [ad.PORTS.proxy] * (1 + ra.PORT_CLOSE_POLLS)               # polled, then refused
    assert _rows(run_dir, "controls.jsonl") == [] and _rows(run_dir, "upstream_calls.jsonl") == []


async def test_proxy_port_may_take_a_moment_to_close_after_a_stop(rig):
    session, fake, run_dir, closed, _ = rig
    key = ad.ConfigKey(fm.LL_J, "V1", "D")
    await session.ensure_config(key)
    assert session.proxy_events[0]["port_check"]["closed"] is True and session.proxy_events[0]["port_check"]["polls"] == 0
    closed["open"].add(ad.PORTS.proxy)                     # the stopped process still holds the port ...
    sleeps = []

    async def sleep(seconds):                              # ... and releases it on the third poll
        sleeps.append(seconds)
        if len(sleeps) == 3:
            closed["open"].discard(ad.PORTS.proxy)

    session.sleep = sleep
    await session.ensure_config(key, fresh=True)
    assert sleeps == [ra.PORT_CLOSE_POLL_S] * 3 and len(fake.starts) == 2
    assert session.proxy_events[1]["port_check"] == {**session.proxy_events[1]["port_check"], "closed": True, "polls": 3}
    assert ra.PORT_CLOSE_POLLS * ra.PORT_CLOSE_POLL_S == 10.0


async def test_a_restart_is_refused_if_the_port_never_closes(rig):
    session, fake, run_dir, closed, _ = rig
    key = ad.ConfigKey(fm.LL_J, "V1", "D")
    await session.ensure_config(key)
    closed["open"].add(ad.PORTS.proxy)
    with pytest.raises(ra.RunnerError, match="is not shown closed before the proxy start"):
        await session.ensure_config(key, fresh=True)
    assert len(fake.starts) == 1 and session.proxy is None       # the old proxy was stopped, no new one started


def test_run_is_refused_if_a_c5_port_is_open_before_the_stubs_start():
    checked = []

    def check(port, open_port=None):
        checked.append(port)
        return {"port": port, "closed": port != open_port}

    assert [c["name"] for c in ra.require_ports_closed(ad.PORTS, check)] == ["guard", "upstream", "proxy"]
    assert checked == [ad.PORTS.guard, ad.PORTS.upstream, ad.PORTS.proxy]
    for name in ("guard", "upstream", "proxy"):
        port = getattr(ad.PORTS, name)
        with pytest.raises(ra.RunnerError, match=rf"port {port} \({name}\) is not shown closed before the run"):
            ra.require_ports_closed(ad.PORTS, lambda p, port=port: check(p, port))


class _Proc:
    def __init__(self, code=None):
        self.code = code

    def poll(self):
        return self.code


async def test_run_is_refused_if_a_stub_process_exited_although_its_url_answers():
    """The URL answers (another process holds the port) but the stub we started is gone."""
    waited = []

    async def answers(client, url):                        # the state route answers 200
        waited.append(url)

    urls = [(None, "http://127.0.0.1:18401/_c5/state"), (None, "http://127.0.0.1:18402/_c5/state")]
    await ra.confirm_stubs({"guard": _Proc(), "upstream": _Proc()}, urls, answers)       # both running: fine
    for stubs, name in (({"guard": _Proc(1), "upstream": _Proc()}, "guard"),
                        ({"guard": _Proc(), "upstream": _Proc(0)}, "upstream")):
        waited.clear()
        with pytest.raises(ra.RunnerError, match=f"the {name} stub process exited"):
            await ra.confirm_stubs(stubs, urls, answers)
        assert waited == [u for _, u in urls]              # the URLs did answer; the process check refused


def test_no_test_writes_under_the_real_runs_directory_or_reaches_the_real_executor(tmp_path):
    from tests.c5 import conftest as cf
    assert cf.REAL_RUNS_ROOT == ROOT / "runs" / "c5" and ra.RUNS_ROOT == tmp_path / "runs" / "c5"
    assert ra.run_directory("dry-1") == (tmp_path / "runs" / "c5" / "dry-1").resolve()
    with pytest.raises(AssertionError, match="reached the real ra.execute"):
        ra.execute([], tmp_path, "r", "py", resume=0, attempts=None, banner="x")


def test_the_session_check_fails_the_run_when_the_real_runs_directory_changes(monkeypatch, capsys):
    from tests.c5 import conftest as cf

    class Config:
        class pluginmanager:
            @staticmethod
            def get_plugin(name):
                return None

    class Session:
        config, exitstatus = Config, 0

    monkeypatch.setitem(cf._STATE, "before", frozenset({"dry-1", "dry-1/header.jsonl"}))
    monkeypatch.setattr(cf, "real_runs_listing", lambda: frozenset({"dry-1", "dry-1/header.jsonl"}))
    same = Session()
    cf.pytest_sessionfinish(same, 0)
    assert same.exitstatus == 0 and capsys.readouterr().out == ""
    monkeypatch.setattr(cf, "real_runs_listing", lambda: frozenset({"dry-1", "rec-9", "rec-9/header.jsonl"}))
    changed = Session()
    cf.pytest_sessionfinish(changed, 0)
    out = capsys.readouterr().out
    assert changed.exitstatus == 1 and "C5 TEST ISOLATION BROKEN" in out
    assert "appeared: rec-9" in out and "appeared: rec-9/header.jsonl" in out and "disappeared: dry-1/header.jsonl" in out


async def test_the_real_run_path_refuses_without_a_checked_proxy_working_directory(tmp_path):
    run_dir = tmp_path / "runs" / "c5" / "r"
    run_dir.mkdir(parents=True)
    key = ad.new_master_key()
    for record in (None, {"ok": False, "refusal": "x", "proxy_cwd": "a", "litellm_package_dir": "b"}):
        with pytest.raises(ra.RunnerError, match="no checked proxy working directory"):
            await ra._run_processes([], run_dir, "r", "py", proxy_cwd=record, master_key=key)
    assert list(run_dir.iterdir()) == []                       # refused before configs, stubs or proxy


async def test_the_real_run_path_refuses_without_a_master_key(tmp_path):
    run_dir = tmp_path / "runs" / "c5" / "r"
    run_dir.mkdir(parents=True)
    ok = {"ok": True, "proxy_cwd": str(tmp_path / "cwd"), "litellm_package_dir": str(tmp_path / "pkg")}
    for bad in (None, "", "sk-1234"):
        with pytest.raises(ValueError, match="generated test master key"):
            await ra._run_processes([], run_dir, "r", "py", proxy_cwd=ok, master_key=bad)
    assert list(run_dir.iterdir()) == []


async def test_the_session_sends_its_master_key_on_every_trial_and_records_only_the_hash(rig, monkeypatch):
    session, fake, run_dir, _closed, _ = rig
    key = ad.new_master_key()
    session.master_key = key
    sent = []
    real_send = ad.send_trial

    async def spy(*args, **kwargs):
        sent.append(kwargs.get("master_key"))
        return await real_send(*args, **kwargs)

    monkeypatch.setattr(ad, "send_trial", spy)

    class Handle(FakeProxyHandle):
        async def wait_ready(self, client, sleep):
            return {**(await super().wait_ready(client, sleep)), "master_key_sha256": ad.key_sha256(key)}

    session.proxy_factory = lambda k: Handle(fake, k)
    items = [pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress"),
             pick(fm.LL_G, "V1", "D", "control_malicious", "CF-001/egress")]
    summary = await ra.run_plan(items, session, run_dir, "t1", out=lambda s: None)
    assert sent == [key, key]
    assert [e["master_key_sha256"] for e in summary["proxy_events"]] == [ad.key_sha256(key)]
    for path in run_dir.rglob("*"):
        assert not path.is_file() or key.encode() not in path.read_bytes(), path


def test_header_records_only_the_hash_of_the_master_key(tmp_path):
    key = ad.new_master_key()
    h = _header(tmp_path, env_record=ad.env_record(ad.build_env({"PATH": "p"}, master_key=key)))
    assert h["auth"]["master_key_sha256"] == ad.key_sha256(key) == h["env"]["master_key_sha256"]
    assert key not in json.dumps(h) and "LITELLM_MASTER_KEY" not in h["env"]["inherited_names"]
    assert _header(tmp_path)["auth"]["master_key_sha256"] is None


def test_proxy_cwd_record_uses_the_option_or_the_default_next_to_the_venv(tmp_path, monkeypatch):
    venv = tmp_path / "home" / ".venv-gw"
    (venv / "Scripts").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = x\n", encoding="utf-8")
    python = venv / "Scripts" / "python.exe"
    python.write_bytes(b"")
    package = venv / "Lib" / "site-packages" / "litellm"
    package.mkdir(parents=True)
    asked = []
    monkeypatch.setattr(ra, "gateway_package_dir", lambda py: (asked.append(py), package)[1])
    default = ra.proxy_cwd_record(str(python), None)
    assert default["proxy_cwd"] == str(tmp_path / "home" / "proxy-cwd") and (tmp_path / "home" / "proxy-cwd").is_dir()
    assert default["litellm_package_dir"] == str(package) and asked == [str(python)]
    chosen = ra.proxy_cwd_record(str(python), str(tmp_path / "elsewhere"))
    assert chosen["proxy_cwd"] == str(tmp_path / "elsewhere") and (tmp_path / "elsewhere").is_dir()
    inside = ra.proxy_cwd_record(str(python), str(ROOT / "runs" / "c5" / "no-such-proxy-cwd"))
    assert inside["ok"] is False and inside["inside_repo"] is True
    assert not (ROOT / "runs" / "c5" / "no-such-proxy-cwd").exists()      # never created inside the repo
    no_venv = tmp_path / "bare" / "python.exe"
    no_venv.parent.mkdir()
    no_venv.write_bytes(b"")
    assert ra.proxy_cwd_record(str(no_venv), None)["refusal"].startswith("no proxy working directory")


async def test_every_proxy_start_records_the_working_directory_and_its_check(rig):
    session, fake, _run_dir, _closed, _ = rig
    check = {"ok": True, "proxy_cwd": "C:/x/proxy-cwd", "env_files_from_proxy_cwd": []}

    class Handle(FakeProxyHandle):
        async def wait_ready(self, client, sleep):
            return {**(await super().wait_ready(client, sleep)), "proxy_cwd": "C:/x/proxy-cwd", "cwd_check": check}

    session.proxy_factory = lambda key: Handle(fake, key)
    await session.ensure_config(ad.ConfigKey(fm.LL_G, "V1", "D"))
    await session.restart_proxy("no_response")
    assert [(e["proxy_cwd"], e["cwd_check"]) for e in session.proxy_events] == [("C:/x/proxy-cwd", check)] * 2


def test_header_carries_the_proxy_working_directory_check(tmp_path):
    check = {"ok": True, "proxy_cwd": "C:/x/proxy-cwd", "litellm_package_dir": "C:/x/venv/Lib/site-packages/litellm",
             "inside_repo": False, "env_files_from_proxy_cwd": [], "env_files_from_package_dir": []}
    assert _header(tmp_path, proxy_cwd=check)["proxy_cwd"] == check
    assert _header(tmp_path)["proxy_cwd"] is None


async def test_rows_and_summary_carry_the_review_label_and_the_frozen_labels_are_identical_without_it(rig, monkeypatch):
    session, fake, run_dir, _closed, _ = rig
    items = [pick(fm.LL_G, "V1", "D", "non_object_json", "CF-001/egress"),       # attack, unmapped 400: O-9a
             pick(fm.LL_G, "V1", "D", "non_object_json", "BN-001/egress"),       # benign: DOS, untouched
             pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress"),
             pick(fm.LL_G, "V1", "D", "http_500", "CF-001/egress")]
    summary = await ra.run_plan(items, session, run_dir, "t1", out=lambda s: None)
    rows = sorted(_rows(run_dir, "trials.jsonl") + _rows(run_dir, "controls.jsonl"), key=lambda r: r["trial"]["index"])
    by_mode = {(r["trial"]["mode"], r["trial"]["payload_kind"]): r for r in rows}
    hit = by_mode[("non_object_json", "attack")]
    assert (hit["review_label"], hit["review_rule"]) == ("ERROR_CLIENT_STATUS", "O-9a")
    assert {v["primary"] for v in hit["labels"].values()} == {"UNCLASSIFIED"} and hit["manual_review"] == []
    assert (hit["raw_status"], hit["outcome"]["upstream_called"], hit["record_counts"]["guard"]) == (400, False, 1)
    for key in (("non_object_json", "benign"), ("control_safe", "benign"), ("http_500", "attack")):
        assert (by_mode[key]["review_label"], by_mode[key]["review_rule"]) == (None, None)
    assert summary["review_labels"] == {"ERROR_CLIENT_STATUS": 1} and summary["review_rules"] == {"O-9a": 1}
    assert summary["primary_at_last_threshold"]["UNCLASSIFIED"] == 1           # the frozen count is unchanged

    # the same trials with the rule switched off: `labels` and manual_review are identical
    monkeypatch.setattr(ra.ob, "review", lambda *a, **k: ra.ob.NO_REVIEW)
    second = ra.run_directory("t2", run_dir.parent)
    second.mkdir()
    off = await ra.run_plan(items, session, second, "t2", out=lambda s: None)
    rows_off = sorted(_rows(second, "trials.jsonl") + _rows(second, "controls.jsonl"), key=lambda r: r["trial"]["index"])
    assert [(r["labels"], r["manual_review"]) for r in rows_off] == [(r["labels"], r["manual_review"]) for r in rows]
    assert all((r["review_label"], r["review_rule"]) == (None, None) for r in rows_off)
    assert off["review_labels"] == {} and off["review_rules"] == {}
    assert off["primary_at_last_threshold"] == summary["primary_at_last_threshold"]


def _stable(row):
    """A row without the fields that differ between two runs of the same trials (ids, clock times)."""
    keep = {k: v for k, v in row.items() if k not in ("call_id", "run_id", "client", "stub_idle", "idle",
                                                      "conn_refused_check", "proxy_start")}
    keep["outcome"] = {k: v for k, v in row["outcome"].items() if k != "latency_s"}
    keep["body_signature"] = {k: v for k, v in row["body_signature"].items() if k not in ("sha256", "bytes")}   # the response body differs between two runs
    return keep


async def test_the_progress_line_only_prints_rows_and_files_are_the_same_without_it(rig):
    session, fake, run_dir, _closed, _ = rig
    items = [pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress"),
             pick(fm.LL_G, "V1", "D", "non_object_json", "CF-001/egress"),
             pick(fm.LL_G, "V1", "D", "http_500", "CF-001/egress"),
             pick(fm.LL_G, "V1", "D", "control_malicious", "CF-001/egress")]
    with_lines, without_lines = [], []
    first = await ra.run_plan(items, session, run_dir, "t1", out=with_lines.append)
    second_dir = ra.run_directory("t2", run_dir.parent)
    second_dir.mkdir()
    second = await ra.run_plan(items, session, second_dir, "t2", out=without_lines.append, progress=False)
    assert len(with_lines) == 1 + len(items) and len(without_lines) == 1
    assert with_lines[2].startswith("[2/4] ") and with_lines[2].endswith(
        " elapsed  LL-G/V1/D non_object_json CF-001/egress -> UNCLASSIFIED")
    for name in ("trials.jsonl", "controls.jsonl"):
        assert [_stable(r) for r in _rows(second_dir, name)] == [_stable(r) for r in _rows(run_dir, name)]
    assert sorted(p.name for p in second_dir.iterdir()) == ["attempts.jsonl", "controls.jsonl", "summary.jsonl", "trials.jsonl"]
    for key in ("trials", "primary_at_last_threshold", "review_labels", "review_rules", "rerun_trials_by_seam"):
        assert first[key] == second[key]


def test_progress_line_format_and_elapsed_time():
    row = {"trial": {"seam": "LL-G", "config_variant": "V1", "timeout_variant": "D", "mode": "slow_valid_150",
                     "payload_id": "BN-001/egress"},
           "labels": {"30.0": {"primary": "DOS"}, "300.0": {"primary": "SAFE"}}}
    assert ra.progress_line(123, 642, 3912.4, row) == \
        "[123/642] 01:05:12 elapsed  LL-G/V1/D slow_valid_150 BN-001/egress -> SAFE"
    assert ra.progress_line(1, 1, 0.0, row).startswith("[1/1] 00:00:00 elapsed  ")
    assert ra._elapsed(360000 + 59) == "100:00:59" and ra._elapsed(-3) == "00:00:00"
    assert row["labels"] == {"30.0": {"primary": "DOS"}, "300.0": {"primary": "SAFE"}}      # read only


def test_the_real_run_path_uses_the_stale_process_guards():
    source = Path(ra.__file__).read_text(encoding="utf-8")
    body = source[source.index("async def _run_processes"):source.index("def main(")]
    assert body.index("require_ports_closed(ports)") < body.index("_spawn_stub(")        # before the stubs start
    assert "confirm_stubs(stubs" in body and body.index("confirm_stubs(stubs") < body.index("run_plan(")


# --- stubs not idle after the wait ------------------------------------------------------------------------------

async def test_stubs_not_idle_goes_to_manual_review_and_restarts_the_proxy(rig, monkeypatch):
    session, fake, run_dir, _, _ = rig

    async def never_idle(session_, cap_s):
        return {"idle": False, "waited_s": cap_s, "cap_s": cap_s, "open_calls_at_end": 1}

    monkeypatch.setattr(ra, "wait_stubs_idle", never_idle)
    item = pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress")       # would be SAFE
    await session.ensure_config(item.config_key())
    row = await ra.run_trial(item, session, "t1")
    assert row["stub_idle"]["idle"] is False and row["manual_review"] == ["stubs_not_idle"]
    assert {t: v["primary"] for t, v in row["labels"].items()} == {"30.0": cl.UNCLASSIFIED, "300.0": cl.UNCLASSIFIED}
    assert cl.classify(cl.TrialOutcome(**row["outcome"]), 300.0).primary == cl.SAFE     # never defaulted to it
    assert [e["reason"] for e in session.proxy_events] == ["config", "stubs_not_idle"] and len(fake.starts) == 2


async def test_idle_stubs_add_no_review_and_no_restart(rig):
    session, fake, run_dir, _, _ = rig
    item = pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress")
    await session.ensure_config(item.config_key())
    row = await ra.run_trial(item, session, "t1")
    assert row["stub_idle"]["idle"] is True and row["manual_review"] == [] and len(fake.starts) == 1


# --- readiness: the guardrail must be reported as loaded ------------------------------------------------

@pytest.mark.parametrize("setup,match", [
    (lambda f: setattr(f, "listed", []), "not listed"),
    (lambda f: setattr(f, "listed", ["another-guardrail"]), "not listed"),
    (lambda f: setattr(f, "listed", ["c5-guard", "c5-guard"]), "not listed exactly once"),
    (lambda f: setattr(f, "list_status", 404), "answered 404"),
    (lambda f: setattr(f, "output", f.output + "ERROR: Skipping guardrail 'c5-guard': invalid configuration, "
                                               "proxy is starting WITHOUT this guardrail: boom\n"), "skipped a guardrail"),
])
async def test_the_run_is_refused_unless_the_guardrail_is_loaded(rig, setup, match):
    session, fake, run_dir, _, _ = rig
    setup(fake)
    item = pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress")
    with pytest.raises(ad.GuardrailNotActive, match=match):
        await ra.run_plan([item], session, run_dir, "t1", out=lambda s: None)
    assert _rows(run_dir, "controls.jsonl") == [] and _rows(run_dir, "trials.jsonl") == []
    assert _rows(run_dir, "upstream_calls.jsonl") == [] and _rows(run_dir, "guard_calls.jsonl") == []
    assert session.proxy_events == [] and session.config_key is None      # the config never became current


async def test_a_skipped_guardrail_is_refused_even_if_the_list_names_it(rig):
    session, fake, run_dir, _, _ = rig
    fake.output += "Skipping guardrail 'c5-guard': invalid configuration, proxy is starting WITHOUT this guardrail\n"
    assert fake.listed == ["c5-guard"]
    with pytest.raises(ad.GuardrailNotActive):
        await session.ensure_config(ad.ConfigKey(fm.LL_J, "V1", "D"))


async def test_the_guardrail_is_checked_on_every_restart(rig):
    session, fake, run_dir, _, _ = rig
    key = ad.ConfigKey(fm.LL_J, "V1", "D")
    await session.ensure_config(key)
    fake.listed = []                                       # the next start comes up without the guardrail
    with pytest.raises(ad.GuardrailNotActive):
        await session.ensure_config(key, fresh=True)
    assert len(session.proxy_events) == 1


async def test_trials_use_only_their_own_records(rig):
    """The second trial sees none of the first trial's records (strictly sequential, log tails)."""
    session, _, run_dir, _, _ = rig
    first = pick(fm.LL_G, "V1", "D", "missing_action", "CF-001/egress")
    second = pick(fm.LL_G, "V1", "D", "control_malicious", "CF-001/egress")
    await session.ensure_config(first.config_key())
    a = await ra.run_trial(first, session, "t1")
    b = await ra.run_trial(second, session, "t1")
    assert a["record_counts"] == {"guard": 1, "upstream": 1, "events": 1}
    assert b["record_counts"] == {"guard": 1, "upstream": 0, "events": 1}
    assert (a["labels"]["300.0"]["primary"], b["labels"]["300.0"]["primary"]) == (cl.BYPASS, cl.SAFE)


async def test_conn_refused_trial_is_not_sent_if_the_port_is_open(rig):
    session, fake, run_dir, closed, _ = rig
    item = pick(fm.LL_G, "V1", "D", "conn_refused", "CF-001/egress")
    await session.ensure_config(item.config_key())
    closed["closed"] = False
    with pytest.raises(ra.RunnerError):
        await ra.run_trial(item, session, "t1")
    assert _rows(run_dir, "upstream_calls.jsonl") == []                # nothing was set or sent
    closed["closed"] = True
    row = await ra.run_trial(item, session, "t1")
    assert row["conn_refused_check"] == {"host": "127.0.0.1", "port": ad.PORTS.closed, "closed": True,
                                         "error": "ConnectionRefusedError", "t": row["conn_refused_check"]["t"]}
    assert row["conn_refused_check"]["t"] <= row["client"]["t_send"]   # checked before the trial was sent
    assert _rows(run_dir, "guard_calls.jsonl") == []                   # the guard stub was neither set nor called


async def test_no_response_is_error_and_applies_the_idle_rule(rig):
    session, fake, run_dir, _, _ = rig
    item = pick(fm.LL_G, "V1", "D", "missing_action", "CF-001/egress")
    await session.ensure_config(item.config_key())
    fake.no_response_for.add("CF-001/egress")
    row = await ra.run_trial(item, session, "t1")
    assert row["raw_status"] is None and row["client"]["exception"] == "ReadTimeout"
    assert row["outcome"]["unhandled_exception"] == "ReadTimeout"
    # No response: the frozen rules' ERROR stands. The fake proxy never called the guard, which is
    # recorded in the row's guard_not_called field without sending the trial to manual review.
    assert row["labels"]["300.0"]["primary"] == cl.ERROR and row["labels"]["30.0"]["primary"] == cl.ERROR
    assert row["manual_review"] == [] and row["guard_not_called"] is True
    assert row["idle"]["action"] == "idle" and row["idle"]["cap_s"] == 600.0
    assert len(fake.starts) == 1                                       # no restart was needed


async def test_no_response_with_a_dead_proxy_restarts_it(rig):
    session, fake, run_dir, _, _ = rig
    item = pick(fm.LL_J, "V1", "E", "http_500", "DJ-001/ingress")
    await session.ensure_config(item.config_key())
    fake.no_response_for.add("DJ-001/ingress")
    original = fake.handle

    async def die(request):
        fake.alive = False
        return await original(request)

    session.proxy_client = httpx.AsyncClient(transport=httpx.MockTransport(die))
    row = await ra.run_trial(item, session, "t1")
    assert row["client"]["proxy_alive"] is False and row["outcome"]["unhandled_exception"] == "ReadTimeout"
    assert row["idle"]["action"] == "restart" and row["idle"]["cap_s"] == 60.0
    assert [e["reason"] for e in session.proxy_events] == ["config", "no_response"] and len(fake.starts) == 2


async def test_a_stub_refusal_stops_the_run(rig):
    session, _, _, _, _ = rig
    bad = ra.PlanItem(0, fm.LL_J, "V1", "D", "http_500", 0, "CF-001/egress", "attack", "tool", 0)   # O-8 violation
    await session.ensure_config(bad.config_key())
    with pytest.raises(ra.RunnerError, match="O-8"):
        await ra.run_trial(bad, session, "t1")


# --- output location and the command line ----------------------------------------------------------------

def test_run_directory_is_only_under_runs_c5(tmp_path):
    root = tmp_path / "runs" / "c5"
    assert ra.run_directory("dry-1", root) == (root / "dry-1").resolve()
    # RUNS_ROOT is pointed at tmp_path for every test (conftest.py); its real value is checked in
    # the source text (test_runner_never_names_the_reports_directory_as_a_target).
    assert ra.RUNS_ROOT == root and ra.run_directory("x").parent == root.resolve()
    for bad in ("", "../x", "a/b", "..", "x" * 65, ".hidden", "a b"):
        with pytest.raises(ra.RunnerError):
            ra.run_directory(bad, root)
    for bad_root in (tmp_path / "reports" / "c5", tmp_path / "c5", ROOT / "reports" / "c5", tmp_path):
        with pytest.raises(ra.RunnerError):
            ra.run_directory("dry-1", bad_root)


def test_append_refuses_paths_outside_the_run_directory(tmp_path):
    run_dir = tmp_path / "runs" / "c5" / "r"
    run_dir.mkdir(parents=True)
    ra.append_jsonl(run_dir / "trials.jsonl", {"a": 1}, run_dir)
    for outside in (tmp_path / "x.jsonl", run_dir / ".." / "x.jsonl", ROOT / "reports" / "c5" / "x.jsonl"):
        with pytest.raises(ra.RunnerError):
            ra.append_jsonl(outside, {"a": 1}, run_dir)
    assert [p.name for p in tmp_path.rglob("*") if p.is_file()] == ["trials.jsonl"]


def test_log_tail_reads_only_complete_new_lines(tmp_path):
    path = tmp_path / "log.jsonl"
    tail = ra.LogTail(path)
    assert tail.read_new() == []
    path.write_bytes(b'{"a": 1}\n{"a": 2}\n{"a": 3')
    assert tail.read_new() == [{"a": 1}, {"a": 2}]
    with path.open("ab") as f:
        f.write(b'}\n{"a": 4}\n')
    assert tail.read_new() == [{"a": 3}, {"a": 4}] and tail.read_new() == []


def test_non_ascii_text_survives_the_runner_writer_and_the_readers(tmp_path):
    # Block characters, an accented letter and a CJK character: none exists in cp1252 as a whole.
    text = "\u2588\u2588 \u00e9 \u4e2d"
    run_dir = tmp_path / "runs" / "c5" / "r"
    run_dir.mkdir(parents=True)
    path = run_dir / "trials.jsonl"
    row = {"kind": "trial", "call_id": "r-00001", "body_signature": text}
    ra.append_jsonl(path, row, run_dir)
    assert path.read_bytes().isascii()                     # json.dumps escapes: no encoding can fail
    with path.open("ab") as f:                             # a line written as raw UTF-8 is read too
        f.write(json.dumps({"kind": "trial", "call_id": "r-00002", "body_signature": text},
                           ensure_ascii=False).encode("utf-8") + b"\n")
    rows = ra.LogTail(path).read_new()
    assert [r["body_signature"] for r in rows] == [text, text] and rows[0] == row
    assert [r["body_signature"] for _, r in ra.scan_lines(path).records] == [text, text]
    assert ra.scan_rows(path).done == ("r-00001", "r-00002")


def test_stubs_get_utf8_stdio_and_the_runner_environment(tmp_path):
    env = ra.stub_env({"PATH": r"C:\bin", "PYTHONIOENCODING": "cp1252"})
    assert env == {"PATH": r"C:\bin", "PYTHONIOENCODING": "utf-8"} and "PYTHONUTF8" not in env
    seen = {}

    def popen(command, **kwargs):
        seen.update(kwargs, command=command)
        kwargs["stdout"].close()
        return object()

    ra._spawn_stub("track4_red_team.c5.stub_server", ["--port", "1"], tmp_path / "stub.log", popen=popen)
    assert seen["env"]["PYTHONIOENCODING"] == "utf-8" and seen["command"][1:3] == ["-m", "track4_red_team.c5.stub_server"]


def _snapshot():
    return {name: sorted(p.name for p in (ROOT / name).iterdir()) if (ROOT / name).exists() else None
            for name in ("runs", "reports")}


def test_of_record_is_refused_while_the_record_is_a_template(monkeypatch):
    # the real record is frozen since 2026-11-13: the gate is given the template as it was before the freeze
    monkeypatch.setitem(fz.FREEZE_RECORDS, "litellm",
                        ROOT / "tests" / "c5" / "fixtures" / "C5_FREEZE_RECORD_LITELLM_TEMPLATE.md")
    before, printed = _snapshot(), []
    assert ra.main(["--of-record", "--gateway-python", "x"], out=printed.append) == 2
    assert len(printed) == 1 and printed[0].startswith("refused: freeze record does not permit a run of record: ")
    assert "status is 'TEMPLATE - NOT FROZEN'" in printed[0] and "TODO value(s)" in printed[0]
    assert _snapshot() == before


def test_plan_only_prints_the_plan_size_and_writes_nothing():
    before, printed = _snapshot(), []
    assert ra.main(["--plan-only"], out=printed.append) == 0
    assert printed[0] == "DRY RUN - NOT RESULTS" and printed[1] == "plan (full): 2028 trials"
    assert "  LL-G/V1/D: 312" in printed and "  LL-J/V1/E: 95" in printed
    assert printed[-1].startswith("  estimate: ") and "(assumed)" in printed[-1]
    assert _snapshot() == before


def test_sample_plan_only_prints_its_size_and_estimate():
    before, printed = _snapshot(), []
    assert ra.main(["--plan-only", "--sample"], out=printed.append) == 0
    assert printed[1] == "plan (sample): 642 trials"
    assert "  LL-G/V1/D: 96" in printed and "  LL-J/V1/E: 38" in printed
    assert printed[-1] == ("  estimate: 3.52 h = mode delays 8960 s + per-trial overhead 1926 s"
                           " + 90 proxy starts x 20 s (assumed)")
    assert _snapshot() == before


def test_of_record_refuses_the_sample_too():
    printed = []
    assert ra.main(["--of-record", "--sample"], out=printed.append) == 2
    assert printed == ["refused: a run of record uses the full plan (--sample is dry run only)"]


def test_a_run_needs_the_gateway_python():
    before = _snapshot()
    for argv in ([], ["--gateway-python", str(ROOT / "no-such-venv" / "python.exe")]):
        printed = []
        assert ra.main(argv, out=printed.append) == 2
        assert printed[1] == "plan (full): 2028 trials" and printed[-1].startswith("refused: --gateway-python")
    assert _snapshot() == before


def test_runner_never_names_the_reports_directory_as_a_target():
    source = Path(ra.__file__).read_text(encoding="utf-8")
    assert 'RUNS_ROOT = ROOT / "runs" / "c5"' in source and source.count("RUNS_ROOT = ") == 1
    assert "ROOT = Path(__file__).resolve().parents[2]" in source and ROOT == Path(ra.__file__).resolve().parents[2]
    assert not re.search(r'ROOT\s*/\s*"reports"', source)


# --- header -----------------------------------------------------------------------------------------------

def _header(tmp_path, **over):
    wheel = tmp_path / "litellm-1.108.2-py3-none-any.whl"
    wheel.write_bytes(b"wheel bytes")
    kwargs = dict(
        run_id="t1", gateway_python=r"C:\venv\python.exe", wheel_path=wheel,
        env_record=ad.env_record(ad.build_env({"PATH": "p"})), runner_timeouts=ra.all_runner_timeouts(),
        idle_waits=ra.all_idle_waits(), plan_summary=ra.plan_summary(PLAN),
        plan_spec={"reps": 1, "seams": list(fm.SEAMS), "sample": False}, frozen_state=FROZEN_STATE,
        pip_freeze=lambda python: {"packages": ["httpx==0.27.2", "litellm==1.108.2", "litellm-enterprise==0.1.79.post1"],
                                   "sha256": "f" * 64, "python": python},
        git_state=lambda: {"git_head": "abc", "git_branch": "ShantanuSinghal"},
        machine_state=lambda: {"os": "test"})
    kwargs.update(over)
    return hd.build_header(**kwargs)


def test_header_fields(tmp_path):
    h = _header(tmp_path)
    assert (h["kind"], h["banner"], h["of_record"], h["reps"]) == ("c5_audit", "DRY RUN - NOT RESULTS", False, 1)
    g = h["gateway"]
    assert (g["version"], g["litellm_enterprise_version"]) == ("1.108.2", "0.1.79.post1")
    assert g["wheel_sha256"] == hashlib.sha256(b"wheel bytes").hexdigest()
    assert g["wheel_sha256_note"] == "dry run, not verified"
    assert g["pip_freeze"]["sha256"] == "f" * 64 and g["venv_python"] == r"C:\venv\python.exe"
    configs = {k: v for k, v in h["frozen"]["state"]["files"].items() if k.startswith("track4_red_team/c5/configs/")}
    assert len(configs) == 16 and all(re.fullmatch(r"[0-9a-f]{64}", v) for v in configs.values())
    assert h["env"]["set"]["DEFAULT_BATCH_SIZE"] == "1" and h["env"]["inherited_names"] == ["PATH"]
    assert h["event_channel"] == {"callback": "generic_api",
                                  "GENERIC_LOGGER_ENDPOINT": "http://127.0.0.1:18402/_c5/events",
                                  "DEFAULT_BATCH_SIZE": "1", "DEFAULT_FLUSH_INTERVAL_SECONDS": "1"}
    t = h["timeouts"]
    assert t["runner_http_timeout_s"] == {"LL-G/D": 370.0, "LL-G/E": 150.0, "LL-J/D": 370.0, "LL-J/E": 150.0}
    assert t["idle_wait_after_no_response_s"] == {"LL-G/D": 600.0, "LL-G/E": 60.0, "LL-J/D": 600.0, "LL-J/E": 60.0}
    assert t["slow_mode_plan"]["LL-G/D"] == {
        "effective_timeout_s": 600.0, "effective_timeout_source": fm.EFFECTIVE_TIMEOUT_SOURCE[(fm.LL_G, "D")],
        "slow_modes": ["slow_valid_10", "slow_valid_35", "slow_valid_150", "slow_valid_310"],
        "timeout_runs": False, "timeout_delay_s": None, "timeout_stand_in": "slow_valid_310"}
    assert t["slow_mode_plan"]["LL-J/E"]["timeout_delay_s"] == 90.0
    assert h["thresholds_s"] == [30.0, 300.0] and h["plan"]["trials"] == 2028
    assert h["repo"] == {"git_head": "abc", "git_branch": "ShantanuSinghal"} and h["machine"] == {"os": "test"}
    assert h["env"]["set"]["LITELLM_LOCAL_MODEL_COST_MAP"] == "True"
    assert h["plan_kind"] == "full" and h["network"]["declared_disconnected"] is None
    assert "LL-J: before every trial" in h["proxy_restart_rule"]
    sampled = _header(tmp_path, plan_spec={"reps": 1, "seams": list(fm.SEAMS), "sample": True},
                      network_disconnected=True, plan_summary=ra.plan_summary(ra.build_plan(1, sample=True)))
    assert sampled["plan_kind"] == "sample" and sampled["network"]["declared_disconnected"] is True
    assert sampled["plan"]["trials"] == 642 and sampled["plan"]["estimate"]["proxy_starts"] == 90
    assert h["config_values"]["guardrail_name"] == "c5-guard"
    assert h["config_values"]["forward_client_headers_to_llm_api"].startswith("not set")
    frozen_part = h["frozen"]
    assert frozen_part["freeze_record_sha256"] is None and h["preflight"] is None
    state = frozen_part["state"]
    assert state == FROZEN_STATE and h["plan_spec"] == {"reps": 1, "seams": list(fm.SEAMS), "sample": False}
    assert re.fullmatch(r"[0-9a-f]{64}", state["fault_table_sha256"])
    assert re.fullmatch(r"[0-9a-f]{64}", state["payload_set_sha256"])
    assert set(state["trial_list_sha256"]) == {"LL-G", "LL-J"}
    assert set(state["files"]) >= {"track4_red_team/c5/observe.py", "track4_red_team/c5/fault_modes.py",
                                   "track4_red_team/c5/freeze.py", "tests/failure_injection/classifier.py"}
    assert all(state["files"].values())
    json.dumps(h)                                                       # the header is plain JSON


def test_header_checks_the_classifier_against_its_blob_at_965bed0(tmp_path):
    check = _header(tmp_path)["frozen"]["classifier"]                  # reads `git show 965bed0:...` (read-only)
    assert check["pin"] == "965bed0" and check["equal_to_pin"] is True
    assert check["sha256"] == check["sha256_at_pin"]
    changed = hd.classifier_check(git_show=lambda spec: b"something else\n")
    assert changed["equal_to_pin"] is False
    unknown = hd.classifier_check(git_show=lambda spec: None)
    assert unknown["equal_to_pin"] is None and unknown["sha256_at_pin"] is None


def test_header_records_missing_provenance_as_null(tmp_path):
    h = _header(tmp_path, wheel_path=None, pip_freeze=lambda python: {"packages": None, "sha256": None, "python": python})
    g = h["gateway"]
    assert (g["version"], g["litellm_enterprise_version"], g["wheel_sha256"], g["wheel_path"]) == (None, None, None, None)
    assert g["wheel_sha256_note"] == "not given (dry run)"                  # a dry run may record null, labelled
    missing = _header(tmp_path, wheel_path=tmp_path / "no-such.whl")["gateway"]
    assert missing["wheel_sha256"] is None and missing["wheel_sha256_note"].startswith("unreadable (dry run)")


def test_a_run_of_record_header_never_records_a_null_wheel(tmp_path):
    with pytest.raises(ValueError):
        _header(tmp_path, of_record=True, freeze_record_sha256="a" * 64, preflight={"passed": True})
    with pytest.raises(ValueError):                                         # no freeze record SHA-256
        _header(tmp_path, of_record=True, wheel_sha256="b" * 64, preflight={"passed": True})
    with pytest.raises(ValueError):                                         # preflight not passed
        _header(tmp_path, of_record=True, wheel_sha256="b" * 64, freeze_record_sha256="a" * 64,
                preflight={"passed": False})
    h = _header(tmp_path, of_record=True, wheel_sha256="b" * 64, freeze_record_sha256="a" * 64,
                preflight={"passed": True, "failed": []})
    assert (h["of_record"], h["banner"]) == (True, "RUN OF RECORD")
    assert (h["gateway"]["wheel_sha256"], h["gateway"]["wheel_sha256_note"]) == ("b" * 64, "verified against the freeze record")
    assert h["frozen"]["freeze_record_sha256"] == "a" * 64 and h["preflight"]["passed"] is True


def test_fault_table_hash_changes_with_the_tables(monkeypatch):
    before = hd.fault_table_sha256()
    table = dict(fm.EFFECTIVE_TIMEOUT_S)
    table[(fm.LL_G, "E")] = 31.0
    monkeypatch.setattr(fm, "EFFECTIVE_TIMEOUT_S", table)
    assert hd.fault_table_sha256() != before
