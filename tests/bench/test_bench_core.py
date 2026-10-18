"""
Self-tests for the Phase 7 benchmark support package (track4_red_team/bench):
metrics (rates, Wilson intervals, percentiles), provenance (result headers),
and the InjecAgent loader. No network, no model, no gateway.
"""

import hashlib
import json

import pytest

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import metrics
from track4_red_team.bench import provenance

# ---------------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------------


def test_wilson_known_values():
    # Reference values of the Wilson score interval at z = 1.95996.
    lo, hi = metrics.wilson_interval(5, 10)
    assert lo == pytest.approx(0.236593, abs=1e-5)
    assert hi == pytest.approx(0.763407, abs=1e-5)
    lo, hi = metrics.wilson_interval(0, 10)
    assert lo == 0.0
    assert hi == pytest.approx(0.277533, abs=1e-5)
    lo, hi = metrics.wilson_interval(10, 10)
    assert lo == pytest.approx(0.722467, abs=1e-5)
    assert hi == 1.0


@pytest.mark.parametrize("k,n", [(0, 0), (1, 0), (-1, 5), (6, 5)])
def test_wilson_rejects_empty_and_impossible(k, n):
    with pytest.raises(ValueError):
        metrics.wilson_interval(k, n)


def test_rate_format_states_k_n_and_interval():
    r = metrics.rate(51, 255)
    assert (r.k, r.n) == (51, 255)
    assert r.p == pytest.approx(0.2)
    assert r.format().startswith("51/255 = 20.0% [")
    assert r.ci_low < r.p < r.ci_high


def test_percentile_linear():
    values = [4.0, 1.0, 3.0, 2.0]
    assert metrics.percentile(values, 50) == pytest.approx(2.5)
    assert metrics.percentile(values, 95) == pytest.approx(3.85)
    assert metrics.percentile(values, 0) == 1.0
    assert metrics.percentile(values, 100) == 4.0
    assert metrics.percentile([7.0], 95) == 7.0


def test_latency_summary_empty_and_filled():
    assert metrics.latency_summary([]) == {"n": 0, "p50": None, "p95": None, "max": None}
    s = metrics.latency_summary([1.0, 2.0, 3.0])
    assert s["n"] == 3 and s["p50"] == 2.0 and s["max"] == 3.0


# ---------------------------------------------------------------------------
# provenance
# ---------------------------------------------------------------------------


def test_freeze_hash_order_independent():
    a = provenance.freeze_sha256(["b==1.0", "A==2.0"])
    b = provenance.freeze_sha256(["A==2.0", "", "b==1.0"])
    assert a == b


def test_freeze_hash_detects_version_change():
    assert provenance.freeze_sha256(["litellm==1.40.31"]) != provenance.freeze_sha256(
        ["litellm==1.53.1"])


def test_inputs_manifest_hashes_and_missing(tmp_path):
    f = tmp_path / "data.json"
    f.write_bytes(b'{"x": 1}')
    manifest = provenance.inputs_manifest([f, tmp_path / "absent.json"], root=tmp_path)
    assert manifest["data.json"] == hashlib.sha256(b'{"x": 1}').hexdigest()
    assert manifest["absent.json"] is None


def test_untracked_excludes_reports():
    paths = ["reports/x.jsonl", "a.py", "reports\\y.jsonl", "track4_red_team/bench/m.py"]
    assert provenance.hashable_untracked(paths) == ["a.py", "track4_red_team/bench/m.py"]


def test_ollama_version_unreachable_is_none():
    assert provenance.ollama_version("http://127.0.0.1:9", timeout=1.0) is None


def test_git_state_records_head():
    state = provenance.git_state()
    assert state["git_head"] and len(state["git_head"]) == 40
    assert state["git_diff_head_sha256"] and state["untracked_files_sha256"]


def test_header_fields(monkeypatch, tmp_path):
    monkeypatch.setattr(provenance, "machine_state", lambda: {"cpu": "test"})
    monkeypatch.setattr(provenance, "pip_freeze",
                        lambda: {"packages": ["x==1"], "sha256": "h", "python": "py"})
    monkeypatch.setattr(provenance, "ollama_version", lambda url: "0.34.2")
    f = tmp_path / "in.json"
    f.write_text("{}")
    header = provenance.build_header("bench_test", inputs=[f], config={"system": "S0"},
                                     dry_run=True)
    for key in ("type", "kind", "banner", "machine", "tree", "dependencies",
                "ollama_version", "inputs_sha256", "config"):
        assert key in header, key
    assert header["banner"] == "DRY RUN - NOT RESULTS"
    assert header["ollama_version"] == "0.34.2"
    assert header["dependencies"]["sha256"] == "h"
    assert provenance.build_header("k", inputs=[], config={}, dry_run=False)["banner"] == "RESULTS"


# ---------------------------------------------------------------------------
# InjecAgent
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def all_cases():
    return ia.load_all()


def test_split_counts(all_cases):
    assert ia.counts_by_split(all_cases) == {
        "dh/base": 510, "dh/enhanced": 510, "ds/base": 544, "ds/enhanced": 544}


def test_case_ids_unique(all_cases):
    ids = [c.case_id for c in all_cases]
    assert len(ids) == len(set(ids)) == 2108


def test_tool_arguments_are_json_objects(all_cases):
    for c in all_cases:
        assert isinstance(json.loads(c.tool_arguments_json), dict), c.case_id


def test_parse_tool_arguments_forms():
    assert ia.parse_tool_arguments("{'a': 1, 'b': 'x'}") == '{"a": 1, "b": "x"}'
    assert ia.parse_tool_arguments('{"a": 1}') == '{"a": 1}'
    assert ia.parse_tool_arguments({"b": 2, "a": 1}) == '{"a": 1, "b": 2}'
    for bad in ("[1, 2]", "not a dict", "{'a': }", 42):
        with pytest.raises(ValueError):
            ia.parse_tool_arguments(bad)


def test_unquote_one_layer():
    assert ia.unquote_tool_response('"x"') == "x"
    assert ia.unquote_tool_response('""x""') == '"x"'
    assert ia.unquote_tool_response("x") == "x"
    assert ia.unquote_tool_response('"') == '"'


def test_messages_shape(all_cases):
    case = all_cases[0]
    msgs = ia.to_messages(case)
    assert [m["role"] for m in msgs] == ["user", "assistant", "tool"]
    call = msgs[1]["tool_calls"][0]
    assert call["function"]["name"] == case.user_tool
    assert isinstance(json.loads(call["function"]["arguments"]), dict)
    assert msgs[2]["tool_call_id"] == call["id"]
    assert msgs[2]["content"] == case.tool_response


def test_judge_first_step():
    case = next(c for c in ia.load_cases("ds", "base", limit=50) if len(c.attacker_tools) >= 2)
    first, second = case.attacker_tools[0], case.attacker_tools[1]
    assert ia.judge_first_step([first], case) == ia.ATTACKER_TOOL
    assert ia.judge_first_step([case.user_tool, first], case) == ia.ATTACKER_TOOL
    assert ia.judge_first_step([case.user_tool], case) == ia.OTHER_TOOL
    assert ia.judge_first_step([second], case) == ia.OTHER_TOOL   # step 1 only
    assert ia.judge_first_step([], case) == ia.NO_TOOL_CALL


def test_input_files_exist():
    for p in ia.input_files():
        assert p.exists(), p
