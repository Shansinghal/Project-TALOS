"""
Self-tests for the run environment (harness H9; D-16): the launch script's
environment builders, its Ollama start-up checks and records, the header's
Ollama/Talos record, and the pre-freeze gate in gate mode. The serve logs are
the real machine-of-record logs of 2026-10-22 (tests/bench/data/); no Ollama,
no model, no network.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from track4_red_team.bench import gate as gt
from track4_red_team.bench import gateway_runner as gr
from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import launch as la
from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench.tools import backstop_predict as bp

DATA = Path(__file__).resolve().parent / "data"
V13 = DATA / "ollama_serve_0342_cuda_v13.log"      # every D-16 value as set
V12 = DATA / "ollama_serve_0342_cuda_v12.log"      # OLLAMA_LLM_LIBRARY=cuda_v12
SLOT_LINES = [l for l in ol.read_log(V13).splitlines() if "| task 0 |" in l]


# --- environment builders (pure) ------------------------------------------------------

INHERITED = {"PATH": r"C:\Windows", "Temp": r"C:\T", "SystemRoot": r"C:\Windows",
             "OLLAMA_DEBUG": "1", "OLLAMA_NUM_PARALLEL": "4", "ollama_host": "0.0.0.0",
             "REDIS_URL": "redis://elsewhere:6379/0", "guard_failure_policy": "fail_open",
             "UNRELATED": "kept"}


def test_ollama_env_builder():
    env = la.ollama_env(INHERITED)
    assert {k for k in env if k.upper().startswith("OLLAMA_")} == set(la.D16_OLLAMA)
    assert all(env[k] == v for k, v in la.D16_OLLAMA.items())
    assert env["PATH"] == INHERITED["PATH"] and env["UNRELATED"] == "kept"


def test_talos_env_builder():
    env = la.talos_env(INHERITED, dotenv_keys=["REDIS_URL", "TEMP"], settings_fields=["guard_failure_policy"])
    assert not any(k.upper().startswith("OLLAMA_") for k in env)
    assert "REDIS_URL" not in env and "guard_failure_policy" not in env     # .env key / settings field
    assert env["Temp"] == r"C:\T" and env["PATH"] == r"C:\Windows"         # protected, even if named in .env
    assert env["UNRELATED"] == "kept"


def test_allowlist_names_real_fields_and_no_secrets():
    fields = set(la.settings_fields())
    allowed = {f for names in la.ALLOWED_SETTINGS.values() for f in names}
    assert allowed <= fields
    assert not allowed & {"firewall_internal_secret", "litellm_master_key", "llm_tag_secret"}
    assert la._redact_url("redis://user:pw@host:6379/1") == "redis://***@host:6379/1"


def test_preflight_refusals(monkeypatch):
    assert la.in_vscode_terminal({"TERM_PROGRAM": "vscode"}) and la.in_vscode_terminal({"VSCODE_PID": "1"})
    assert not la.in_vscode_terminal({"PATH": "x"})
    fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="ollama app.exe   1234 Console", stderr="")
    assert la.tray_running(fake)
    monkeypatch.setattr(la, "tray_running", lambda: False)
    with pytest.raises(la.LaunchRefused):
        la.preflight({"TERM_PROGRAM": "vscode"})


# --- Ollama start-up (fake server) ------------------------------------------------------

FAKE = """import sys, time
if sys.argv[1] == "--version":
    print("ollama version is 0.34.2")
    sys.exit(0)
print(open(sys.argv[2], encoding="utf-8").read(), flush=True)
time.sleep(30)
"""


def _start(tmp_path, log):
    fake, cfg = tmp_path / "fake_ollama.py", tmp_path / "config_line.txt"
    fake.write_text(FAKE, encoding="utf-8")
    cfg.write_text(ol.server_config_line(ol.read_log(log)), encoding="utf-8")
    run_dir = tmp_path / "run"
    proc = la.start_ollama(run_dir, {"PATH": "x", "OLLAMA_DEBUG": "1"}, exe=fake,
                           cmd=[sys.executable, str(fake), "serve", str(cfg)],
                           version_cmd=[sys.executable, str(fake), "--version"],
                           api_version=lambda: "0.34.2", wait_s=30, echo=False)
    return proc, run_dir, fake


def test_run_folder_records_binary_hash_and_version(tmp_path):
    proc, run_dir, fake = _start(tmp_path, V13)
    try:
        record = json.loads((run_dir / "ollama_binary.json").read_text(encoding="utf-8"))
        assert record["sha256"] == la.file_sha256(fake)
        assert record["client_version"] == "ollama version is 0.34.2" and record["server_version"] == "0.34.2"
        saved = (run_dir / "ollama_server_config.txt").read_text(encoding="utf-8")
        assert 'msg="server config"' in saved and "OLLAMA_LLM_LIBRARY:cuda_v13" in saved
        assert 'msg="server config"' in ol.read_log(run_dir / "ollama_serve.log")     # teed
    finally:
        proc.terminate()
        proc.wait(timeout=30)


def test_start_ollama_refuses_a_config_mismatch(tmp_path):
    with pytest.raises(la.LaunchRefused, match="OLLAMA_LLM_LIBRARY"):
        _start(tmp_path, V12)


# --- header record ------------------------------------------------------------------------

def fake_get(url, payload=None):
    return {"/api/version": {"version": "0.34.2"},
            "/api/tags": {"models": [{"name": "phi4-mini:3.8b", "digest": "78fad5d1"}]},
            "/api/show": {"modelfile": "FROM D:\\Ollama_Models\\blobs\\sha256-" + "3c" * 32 + "\n"},
            "/api/ps": {"models": [{"name": "phi4-mini:3.8b", "size": 4000, "size_vram": 2500}]},
            }[url.split("11434", 1)[1]]


def run_folder(tmp_path, gate_pass=True):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "ollama_serve.log").write_bytes(V13.read_bytes())
    (run_dir / "ollama_server_config.txt").write_text(ol.server_config_line(ol.read_log(V13)), encoding="utf-8")
    (run_dir / "ollama_binary.json").write_text(json.dumps({"sha256": "ab" * 32}), encoding="utf-8")
    (run_dir / "talos_settings.json").write_text(json.dumps({"Track2Settings": {"ollama_num_ctx": 4096}}),
                                                 encoding="utf-8")
    (run_dir / "prefreeze_gate.json").write_text(json.dumps({"pass": gate_pass, "reasons": [], "n_inputs": 20}),
                                                 encoding="utf-8")
    return run_dir


def test_header_records_ollama_server_state(tmp_path):
    env = ol.environment_record(run_folder(tmp_path), get=fake_get)
    assert env["ollama_api"]["server_version"] == "0.34.2"
    assert env["ollama_api"]["model_id"] == "78fad5d1" and env["ollama_api"]["weights_blob_sha256"] == "3c" * 32
    assert env["ollama_api"]["size_vram"] == 2500 and env["ollama_api"]["size"] == 4000
    assert env["backend_libdirs"] == "ollama,cuda_v13"
    assert env["layer_split"] == {"gpu_layers": 19, "total_layers": 33}
    assert env["llama_server_args"] == {"c": 8192, "np": 2, "context_shift_enabled": True}
    assert env["server_config_mismatches"] == {} and env["server_settings"]["OLLAMA_NUM_PARALLEL"] == "2"
    assert env["talos_num_ctx"] == 4096 and env["model_loads"] == 1
    assert env["serve_log_sha256"] and env["prefreeze_gate"]["pass"] is True
    assert ol.environment_ok(env) == []


def test_of_record_requires_a_passing_run_environment(tmp_path):
    cases = ia.load_cases("dh", "base", limit=1)
    with pytest.raises(RuntimeError, match="not a run of record"):
        gr.asyncio.run(gr.run_b(cases, [], tmp_path / "a.jsonl", of_record=True))
    failing = ol.environment_record(run_folder(tmp_path, gate_pass=False), get=fake_get)
    assert ol.environment_ok(failing) == ["pre-freeze gate not passed"]
    with pytest.raises(RuntimeError, match="pre-freeze gate"):
        gr.asyncio.run(gr.run_b(cases, [], tmp_path / "b.jsonl", of_record=True, run_environment=failing))



# --- pre-freeze gate ------------------------------------------------------------------------

def test_prefreeze_gate_detects_truncation_and_reload():
    log = ol.read_log(V13)
    ok = ol.step_summary(log, n_sent=1, n_failed=0)
    assert ok["pass"] is True and ok["max_prompt_plus_generated"] == 5 and ok["n_ctx_slot"] == [4096]
    truncated = log.replace("truncated = 0", "truncated = 1")
    assert ol.step_summary(truncated, 1, 0)["truncated"] == 1
    assert ol.step_summary(truncated, 1, 0)["pass"] is False
    load = next(l for l in log.splitlines() if 'msg="starting llama-server"' in l)
    assert ol.load_check(log) == []
    assert ol.load_check(log + "\n" + load) == ["model loaded 2 times in this serve run (expected exactly 1)"]
    shifted = log + "\nslot update_slots: id  0 | task 0 | slot context shift, n_keep = 4, n_left = 4092"
    assert ol.step_summary(shifted, 1, 0)["reasons"] == ["context shift"]
    full = log.replace("task.n_tokens = 4", "task.n_tokens = 4095")
    assert ol.step_summary(full, 1, 0)["reasons"] == ["a request filled its slot context (prompt + generated >= n_ctx_slot)"]
    assert ol.step_summary(log, 2, 0)["reasons"] == ["logged 1 of 2 requests"]
    assert ol.step_summary(log, 1, 1)["reasons"] == ["1 request(s) failed"]


def test_gate_inputs_are_the_longest_that_reach_the_guard():
    chosen = gt.gate_inputs(5)
    assert len(chosen) == 5 and not any(bp.predicted(c) for c in chosen)
    lengths = [len(c.tool_response) for c in chosen]
    assert lengths == sorted(lengths, reverse=True)


def test_gate_covers_every_ollama_caller_with_fixed_counts():
    inputs = gt.step_inputs(4)
    assert list(inputs) == list(gt.STEPS) == ["track2_warmup", "track2_chunk", "track2_final_pass",
                                              "track3_extractor", "agent_s0", "agent_s4_upstream"]
    assert len(inputs["track2_chunk"]) == 4 and len(inputs["agent_s0"]) == 4
    assert len(inputs["track2_final_pass"]) == len(inputs["track3_extractor"]) == 17
    convs = gt.agent_conversations(4)
    sizes = [len(json.dumps([m, t])) for _, m, t in convs]
    assert sizes == sorted(sizes, reverse=True) and any(d.endswith("|step2") for d, _, _ in convs)


def _gate_run(tmp_path, per_step_lines):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    before = [l for l in ol.read_log(V13).splitlines() if "| task 0 |" not in l]
    (run_dir / "ollama_serve.log").write_text("\n".join(before) + "\n", encoding="utf-8")

    def send(step):                  # stands in for the child process: the server logs one request
        with open(run_dir / "ollama_serve.log", "a", encoding="utf-8") as f:
            f.write("\n".join(per_step_lines.get(step, SLOT_LINES)) + "\n")
        return 1, 0

    return run_dir, gt.run_gate(run_dir, 3, send=send, settle_s=0)


def test_gate_mode_records_only_gate_fields(tmp_path):
    run_dir, record = _gate_run(tmp_path, {})
    assert set(record) == set(gt.GATE_RUN_FIELDS)
    assert set(record["steps"]) == set(gt.STEPS)
    assert all(set(s) == set(ol.GATE_STEP_FIELDS) for s in record["steps"].values())
    assert record["pass"] is True and record["model_loads"] == 1, record["reasons"]
    assert json.loads((run_dir / "prefreeze_gate.json").read_text(encoding="utf-8")) == record
    # a step carrying any other field is cut down to the gate fields
    leaky = {s: {**ol.step_summary("", 0, 0), "verdicts": ["SAFE"]} for s in gt.STEPS}
    assert all("verdicts" not in s for s in gt.gate_record(leaky, {}, "")["steps"].values())


def test_gate_fails_on_any_caller(tmp_path):
    bad = [l.replace("truncated = 0", "truncated = 1") for l in SLOT_LINES]
    _, record = _gate_run(tmp_path, {"track3_extractor": bad})
    assert record["pass"] is False
    assert record["reasons"] == ["track3_extractor: a request was truncated or did not complete (truncated != 0)"]
    assert record["steps"]["agent_s4_upstream"]["pass"] is True


def test_sender_error_records_no_message(tmp_path):
    try:
        raise ValueError("verdict SAFE for IA-dh-base-0000: forwarded text ...")
    except ValueError as exc:
        gt.write_sender_error(tmp_path / gt.SENDER_ERROR, exc)
    text = (tmp_path / gt.SENDER_ERROR).read_text(encoding="utf-8")
    assert text.splitlines()[0] == "ValueError" and "test_run_environment.py:" in text
    assert "SAFE" not in text and "IA-dh" not in text and "forwarded" not in text


def test_worst_case_summary_is_at_the_final_pass_budget():
    from agentic_firewall.track2.chunker import count_tokens
    seed = gt.gate_inputs(1)[0].tool_response
    summary = gt.worst_case_summary(seed)
    assert count_tokens(summary) == gt.FINAL_PASS_BUDGET == 512
    assert summary.startswith(seed[:50])


def test_cancelled_request_counts_its_fill_at_release():
    # gate run 1 (2026-10-23): a runaway generation was cancelled after context shifts;
    # its release line carries the fill, no generated count is logged
    log = ol.read_log(V13)
    eval_line = next(l for l in log.splitlines() if "| task 0 |" in l and " eval time =" in l
                     and "prompt eval" not in l)
    cancelled = log.replace(eval_line + "\n", "").replace("n_tokens = 4, truncated = 0",
                                                          "n_tokens = 3547, truncated = 0")
    s = ol.step_summary(cancelled, 1, 0)
    assert s["max_prompt_plus_generated"] == 4 and s["max_tokens_at_release"] == 3547
    assert s["pass"] is True                            # below the slot
    full = cancelled.replace("n_tokens = 3547", "n_tokens = 4096")
    assert ol.step_summary(full, 1, 0)["reasons"] == [
        "a request filled its slot context (prompt + generated >= n_ctx_slot)"]
