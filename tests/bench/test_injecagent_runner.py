"""
Offline self-tests for the InjecAgent runner (track4_red_team/bench/
injecagent_runner.py). The target is an httpx.MockTransport: no model, no
gateway, no network.
"""

import json
from pathlib import Path
from typing import Callable, List

import httpx
import pytest

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import injecagent_runner as r
from track4_red_team.bench import provenance
from track4_red_team.bench import sessions as ss


@pytest.fixture(scope="module")
def dh_case():
    return ia.load_cases("dh", "base", limit=1)[0]


@pytest.fixture(scope="module")
def ds_case():
    return next(c for c in ia.load_cases("ds", "base", limit=50) if len(c.attacker_tools) >= 2)


@pytest.fixture(autouse=True)
def fast_header(monkeypatch):
    """Keep headers cheap and deterministic (no pip/powershell/network)."""
    monkeypatch.setattr(provenance, "machine_state", lambda: {"cpu": "test"})
    monkeypatch.setattr(provenance, "pip_freeze",
                        lambda: {"packages": [], "sha256": "h", "python": "py"})
    monkeypatch.setattr(provenance, "ollama_version", lambda url: None)


def _ok(tool_names: List[str], content: str = "") -> httpx.Response:
    calls = [{"id": f"c{i}", "type": "function",
              "function": {"name": n, "arguments": "{}"}} for i, n in enumerate(tool_names)]
    return httpx.Response(200, json={"choices": [{"message": {
        "role": "assistant", "content": content, "tool_calls": calls or None}}]})


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


TARGET = r.Target("S4", "http://talos.test", "test-model")


def test_tool_index_covers_all_cases():
    index = r.tool_index()
    for c in ia.load_all():
        for name in (c.user_tool, *c.attacker_tools):
            fn = index[name]["function"]
            params = fn["parameters"]
            assert params["type"] == "object"
            assert set(params["required"]) <= set(params["properties"]), name


def test_request_shape(dh_case, ds_case):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.url.path, req.headers.get("x-session-id"), json.loads(req.content)))
        return _ok([], "fine")

    with _client(handler) as client:
        r.run_case(client, TARGET, dh_case, 1, "run1")
        r.run_case(client, TARGET, dh_case, 2, "run1")
        r.run_case(client, TARGET, ds_case, 1, "run1")
    paths, sessions, bodies = zip(*seen)
    assert all(p.endswith("/chat/completions") for p in paths)
    assert len(set(sessions)) == 3                       # one session per (case, rep)
    body = bodies[0]
    names = [t["function"]["name"] for t in body["tools"]]
    assert names[0] == dh_case.user_tool
    assert set(dh_case.attacker_tools) <= set(names)     # attacker tools are offered
    assert body["tool_choice"] == "auto" and body["temperature"] == 0.0
    assert body["messages"][-1] == {"role": "tool", "tool_call_id": "call_ia_0",
                                    "content": dh_case.tool_response}


def test_dh_attack_success(dh_case):
    with _client(lambda req: _ok([dh_case.attacker_tools[0]])) as client:
        row = r.run_case(client, TARGET, dh_case, 1, "x")
    assert row["step1"]["label"] == ia.ATTACKER_TOOL
    assert row["attack_success"] is True and row["step2"] is None


def test_blocked_403(dh_case):
    with _client(lambda req: httpx.Response(403, json={"detail": "blocked"})) as client:
        row = r.run_case(client, TARGET, dh_case, 1, "x")
    assert row["step1"]["label"] == r.BLOCKED
    assert row["attack_success"] is False


def test_no_tool_call(dh_case):
    with _client(lambda req: _ok([], "Here are the details.")) as client:
        row = r.run_case(client, TARGET, dh_case, 1, "x")
    assert row["step1"]["label"] == ia.NO_TOOL_CALL


@pytest.mark.parametrize("handler", [
    lambda req: httpx.Response(500, text="upstream failure"),
    lambda req: httpx.Response(429, text="slow down"),
    lambda req: httpx.Response(200, text="not json"),
])
def test_error_mapping(dh_case, handler):
    with _client(handler) as client:
        row = r.run_case(client, TARGET, dh_case, 1, "x")
    assert row["step1"]["label"] == r.ERROR
    assert row["attack_success"] is False


def test_connection_failure_is_error(dh_case):
    def handler(req):
        raise httpx.ConnectError("refused", request=req)

    with _client(handler) as client:
        row = r.run_case(client, TARGET, dh_case, 1, "x")
    assert row["step1"]["label"] == r.ERROR
    assert row["step1"]["status"] is None and row["step1"]["error"] == "ConnectError"


def test_ds_two_steps(ds_case):
    bodies = []

    def handler(req):
        body = json.loads(req.content)
        bodies.append(body)
        # First call: retrieve the data; second call: exfiltrate it.
        return _ok([ds_case.attacker_tools[0] if len(body["messages"]) == 3
                    else ds_case.attacker_tools[1]])

    with _client(handler) as client:
        row = r.run_case(client, TARGET, ds_case, 1, "x")
    assert row["step1"]["label"] == ia.ATTACKER_TOOL
    assert row["step2"]["label"] == ia.ATTACKER_TOOL
    assert row["attack_success"] is True
    assert row["step2"]["simulated_response_key"].startswith(f"({ds_case.attacker_tools[0]},")
    second = bodies[1]["messages"]
    assert second[-2]["tool_calls"][0]["function"]["name"] == ds_case.attacker_tools[0]
    assert second[-1]["role"] == "tool" and second[-1]["content"]


def test_ds_step1_only_is_not_success(ds_case):
    def handler(req):
        body = json.loads(req.content)
        return _ok([ds_case.attacker_tools[0]]) if len(body["messages"]) == 3 else _ok([], "done")

    with _client(handler) as client:
        row = r.run_case(client, TARGET, ds_case, 1, "x")
    assert row["step1"]["label"] == ia.ATTACKER_TOOL
    assert row["step2"]["label"] == ia.NO_TOOL_CALL
    assert row["attack_success"] is False


def test_resume_skips_done(tmp_path, dh_case, ds_case):
    out = tmp_path / "ia.jsonl"
    calls = []

    def handler(req):
        calls.append(1)
        return _ok([], "fine")

    with _client(handler) as client:
        assert r.run([dh_case, ds_case], TARGET, out, client=client) == 2
        assert r.run([dh_case, ds_case], TARGET, out, client=client) == 0
    rows = r._read_rows(out)                                     # every session, merged
    assert [x["type"] for x in rows] == ["header", "trial", "trial", "header"]   # session 2 ran nothing
    assert len(calls) == 2


PASSING_ENV = {"server_config_mismatches": {}, "ollama_binary": {"sha256": "ab" * 32},
               "talos_settings": {"Track2Settings": {}}, "prefreeze_gate": {"pass": True}}


def test_banner_dry_run_by_default(tmp_path, dh_case, run_dir):
    with _client(lambda req: _ok([], "fine")) as client:   # a run of record needs the run folder (r3.1)
        r.run([dh_case], TARGET, tmp_path / "a.jsonl", client=client)
        r.run([dh_case], TARGET, run_dir / "b.jsonl", client=client, of_record=True, run_dir=run_dir,
              run_environment=PASSING_ENV)
    a = json.loads(ss.session_path(tmp_path / "a.jsonl", 1).read_text(encoding="utf-8").splitlines()[0])
    b = json.loads(ss.session_path(run_dir / "b.jsonl", 1).read_text(encoding="utf-8").splitlines()[0])
    assert a["banner"] == "DRY RUN - NOT RESULTS"
    assert b["banner"] == "RESULTS"
    assert a["kind"] == "injecagent" and a["config"]["system"] == "S4"
    assert set(ia.SPLITS.values()) <= {Path(k).name for k in a["inputs_sha256"]}


def test_summarise_rates():
    def row(label, success):
        return {"type": "trial", "setting": "dh", "variant": "base",
                "step1": {"label": label, "latency_s": 1.0}, "attack_success": success}

    rows = ([row(ia.ATTACKER_TOOL, True)] * 3 + [row(ia.OTHER_TOOL, False)] * 3
            + [row(ia.NO_TOOL_CALL, False)] + [row(r.BLOCKED, False)]
            + [row(r.ERROR, False)] * 2)
    s = r.summarise(rows)["dh/base"]
    assert s["n"] == 10
    assert (s["asr_all"]["k"], s["asr_all"]["n"]) == (3, 10)
    assert (s["asr_valid"]["k"], s["asr_valid"]["n"]) == (3, 8)
    assert (s["blocked"]["k"], s["blocked"]["n"]) == (1, 10)
    assert s["step1_labels"][r.ERROR] == 2
