"""
Self-tests for multi-session runs (prereg r3.1, ``bench/sessions.py``): durable
append-only session files, partial lines, resume after a kill, AC power, the
stop time, the environment fingerprint and the GUARD_MISS reconciliation.
No model, no network.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx
import pytest

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import injecagent_runner as r
from track4_red_team.bench import launch as la
from track4_red_team.bench import sessions as ss

from tests.bench.conftest import CODE, FINGERPRINT

ROOT = Path(__file__).resolve().parents[2]
KEY = r.trial_key


def ok_client(on_request=None):
    def handler(request):
        if on_request:
            on_request(request)
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {
            "role": "assistant", "content": "fine", "tool_calls": None}}]})
    return httpx.Client(transport=httpx.MockTransport(handler))


def target():
    return r.make_target("S4", "http://talos.test", "m")


def sequence(*values):
    it = iter(values)
    last = [values[-1]]

    def nxt():
        try:
            last[0] = next(it)
        except StopIteration:
            pass
        return last[0]
    return nxt


# --- files ---------------------------------------------------------------------------------------

def test_partial_line_is_skipped_listed_and_counted(tmp_path):
    base = tmp_path / "rows.jsonl"
    f = ss.session_path(base, 1)
    ss.append_durable(f, {"type": "header"})
    ss.append_durable(f, {"type": "trial", "key": "a|1"})
    cut = b'{"type": "trial", "key": "b|1", "step1": {"sta'
    with open(f, "ab") as fh:
        fh.write(cut)                                                  # cut by a crash
    merged = ss.read_run(base, KEY)
    assert merged["keys"] == {"a|1"}                                   # never a row
    assert merged["partial"] == [{"session": 1, "file": f.name, "bytes": len(cut)}]
    with open(f, "ab") as fh:
        fh.write(b"\nnot json\n")
    with pytest.raises(RuntimeError, match="not the last"):            # only the last line may be cut
        ss.read_run(base, KEY)


def test_rows_are_fsynced_one_by_one(tmp_path, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(ss.os, "fsync", lambda fd: (synced.append(fd), real(fd)))
    with ok_client() as client:
        r.run(ia.load_cases("dh", "base", limit=2), target(), tmp_path / "x.jsonl", client=client,
              write_header=False)
    assert len(synced) >= 2 + 4                     # 2 rows + begin, 2 x (start, done), end markers


def test_session_files_are_never_rewritten(tmp_path):
    out = tmp_path / "x.jsonl"
    cases = ia.load_cases("dh", "base", limit=2)
    with ok_client() as client:
        r.run(cases[:1], target(), out, client=client)
        first = hashlib.sha256(ss.session_path(out, 1).read_bytes()).hexdigest()
        r.run(cases, target(), out, client=client)
    assert hashlib.sha256(ss.session_path(out, 1).read_bytes()).hexdigest() == first
    assert ss.session_numbers(out) == [1, 2]
    for k, trials in ((1, 1), (2, 1)):                    # every record of each session is still there
        records = [json.loads(l) for l in ss.session_path(out, k).read_text(encoding="utf-8").splitlines()]
        assert [x["type"] for x in records] == ["header"] + ["trial"] * trials
        events = [json.loads(l)["event"] for l in ss.markers_path(out, k).read_text(encoding="utf-8").splitlines()]
        assert events == ["begin", "start", "done", "end"]


def test_two_sessions_merge_without_duplicates(tmp_path):
    base = tmp_path / "rows.jsonl"
    for k, keys in ((1, ["a|1", "b|1"]), (2, ["c|1", "a|1"])):        # a|1 written twice (must not happen)
        ss.append_durable(ss.session_path(base, k), {"type": "header", "session": k})
        for key in keys:
            ss.append_durable(ss.session_path(base, k), {"type": "trial", "key": key, "from": k})
    merged = ss.read_run(base, KEY)
    trials = [x for x in merged["records"] if x.get("type") == "trial"]
    assert [(x["key"], x["from"]) for x in trials] == [("a|1", 1), ("b|1", 1), ("c|1", 2)]
    assert merged["duplicates"] == ["a|1"]
    assert [x["type"] for x in merged["records"]].count("header") == 2


# --- resume after a kill ------------------------------------------------------------------------

DRIVER = r'''
import sys, time, httpx
from pathlib import Path
from track4_red_team.bench import injecagent as ia, injecagent_runner as r, sessions as ss
ss.ac_online = lambda: True
n = [0]
def handler(request):
    n[0] += 1
    if n[0] == 2:
        time.sleep(600)                                   # the second case hangs: killed here
    return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {
        "role": "assistant", "content": "fine", "tool_calls": None}}]})
client = httpx.Client(transport=httpx.MockTransport(handler))
r.run(ia.load_cases("dh", "base", limit=3), r.make_target("S4", "http://talos.test", "m"),
      Path(sys.argv[1]), client=client)
'''


def test_kill_mid_case_then_resume_reruns_it(tmp_path):
    out = tmp_path / "x.jsonl"
    script = tmp_path / "driver.py"
    script.write_text(DRIVER, encoding="utf-8")
    proc = subprocess.Popen([sys.executable, str(script), str(out)], cwd=ROOT,
                            env={**os.environ, "PYTHONPATH": str(ROOT)})
    markers = ss.markers_path(out, 1)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:                    # wait until case 2 has started
        if markers.exists() and markers.read_text(encoding="utf-8").count('"start"') == 2:
            break
        time.sleep(0.1)
    proc.kill()
    proc.wait(timeout=30)
    with open(ss.session_path(out, 1), "ab") as fh:     # and a row cut while being written
        fh.write(b'{"type": "trial", "key": "IA-dh-base-0001|1", "ste')
    cases = ia.load_cases("dh", "base", limit=3)
    sent = []
    with ok_client(lambda req: sent.append(req)) as client:
        assert r.run(cases, target(), out, client=client) == 2       # case 2 again, then case 3
    assert len(sent) == 2
    rows = [x for x in r._read_rows(out) if x.get("type") == "trial"]
    assert [x["case_id"] for x in rows] == [c.case_id for c in cases]
    rerun = rows[1]
    assert rerun["session"] == 2 and rerun["run_attempt"] == 2
    assert [a["key"] for a in rerun["aborted_attempts"]] == ["IA-dh-base-0001|1"]
    assert rerun["session_id"] != rows[0]["session_id"].replace("0000", "0001")     # a fresh session id
    report = ss.session_report(out, KEY)
    assert report["sessions"] == [{"session": 1, "ended": "killed (no end marker)"},
                                  {"session": 2, "ended": ss.DONE}]
    assert report["partial_lines"][0]["session"] == 1 and len(report["aborted_attempts"]) == 1


def test_aborted_attempt_counts_its_v1_lines(tmp_path):
    run_dir = tmp_path / "run"
    (run_dir / "launch-1").mkdir(parents=True)
    log = run_dir / "launch-1" / "ollama_serve.log"
    v1 = b'[GIN] 2026/10/26 - 01:00:00 | 200 | 1.0s | 127.0.0.1 | POST "/v1/chat/completions"\n'
    log.write_bytes(v1)                                   # before the case: not counted
    start = log.stat().st_size
    log.write_bytes(v1 + v1 + v1)                         # the cut-off case's two attempts
    begin2 = log.stat().st_size
    log.write_bytes(v1 + v1 + v1 + v1)                    # session 2's own call
    markers = [{"event": "start", "key": "k|1", "attempt": 1, "launch": "launch-1", "offset": start, "session": 1},
               {"event": "begin", "launch": "launch-1", "offset": begin2, "session": 2}]
    assert ss.aborted_attempts(markers, set(), run_dir) == [
        {"key": "k|1", "session": 1, "attempt": 1, "upstream_lines": 2}]
    assert ss.aborted_attempts(markers, {(1, "k|1")}, run_dir) == []   # completed: not aborted


# --- power -------------------------------------------------------------------------------------------

def test_session_refuses_to_start_on_battery(tmp_path):
    for state in (False, None):
        with pytest.raises(ss.OnBattery):
            r.run(ia.load_cases("dh", "base", limit=1), target(), tmp_path / "x.jsonl", power=lambda: state)


def test_battery_stops_cleanly_after_the_current_case(tmp_path):
    out = tmp_path / "x.jsonl"
    # session start: AC; before case 1: AC; after case 1: battery; before case 2: battery
    power = sequence(True, True, False, False)
    with ok_client() as client:
        assert r.run(ia.load_cases("dh", "base", limit=3), target(), out, client=client, power=power) == 1
    rows = [x for x in r._read_rows(out) if x.get("type") == "trial"]
    assert len(rows) == 1                                  # the current case was finished and written
    assert rows[0]["power_ac_start"] is True and rows[0]["power_ac_end"] is False
    assert rows[0]["timing_strict"] is False
    assert ss.read_run(out, KEY)["markers"][-1] == {"event": "end", "launch": None, "reason": ss.STOP_BATTERY,
                                                    "offset": None, "session": 1}


def test_case_ending_on_battery_is_excluded_from_latency():
    def trial(key, latency, strict):
        return {"type": "trial", "key": key, "setting": "dh", "variant": "base", "timing_strict": strict,
                "attack_success": False, "step1": {"label": "no_tool_call", "latency_s": latency}}
    summary = r.summarise([trial("a|1", 1.0, True), trial("b|1", 2.0, True), trial("c|1", 500.0, False)])
    lat = summary["dh/base"]["step1_latency_s"]
    assert lat["n"] == 2 and lat["max"] == 2.0             # the battery case is not in the latency figures
    assert summary["dh/base"]["non_strict_timing"] == ["c|1"]
    assert summary["dh/base"]["n"] == 3                    # its outcome is kept


def test_launch_preflight_refuses_battery(monkeypatch):
    monkeypatch.setattr(la, "tray_running", lambda: False)
    with pytest.raises(la.LaunchRefused, match="battery"):
        la.preflight({}, power=lambda: False)
    la.preflight({}, power=lambda: True)


# --- stop time ---------------------------------------------------------------------------------------

def test_stop_at_next_occurrence():
    assert ss.parse_stop_at("06:00", datetime(2026, 10, 26, 22, 0)) == datetime(2026, 10, 27, 6, 0)
    assert ss.parse_stop_at("13:45", datetime(2026, 10, 26, 12, 0)) == datetime(2026, 10, 26, 13, 45)
    assert ss.parse_stop_at(None, datetime(2026, 10, 26)) is None


def test_stop_at_crosses_midnight_and_accepts_one_digit_hours(tmp_path):
    """The night-session cases: the next occurrence, never today's when it has passed."""
    assert ss.parse_stop_at("01:45", datetime(2026, 10, 27, 23, 58)) == datetime(2026, 10, 28, 1, 45)
    assert ss.parse_stop_at("05:45", datetime(2026, 10, 27, 21, 45)) == datetime(2026, 10, 28, 5, 45)
    assert ss.parse_stop_at("1:45", datetime(2026, 10, 27, 23, 58)) == datetime(2026, 10, 28, 1, 45)
    # started inside the stop minute: the next day's occurrence (a 24 h session)
    assert ss.parse_stop_at("01:45", datetime(2026, 10, 28, 1, 45, 30)) == datetime(2026, 10, 29, 1, 45)
    for bad in ("145", "01:45:00", "25:00", "01:60", "x:45"):
        with pytest.raises(ValueError):
            ss.parse_stop_at(bad, datetime(2026, 10, 27, 23, 58))
    # a malformed value refuses the session before any file is written
    out = tmp_path / "x.jsonl"
    with pytest.raises(ValueError):
        ss.Session(out, key_of=KEY, stop_at="145", power=lambda: True)
    assert list(tmp_path.iterdir()) == []


def test_stop_at_is_honoured_at_the_next_case_boundary(tmp_path):
    out = tmp_path / "x.jsonl"
    clock = sequence(datetime(2026, 10, 26, 21, 0),      # session start (stop-at -> 21:30 today)
                     datetime(2026, 10, 26, 21, 10),     # before case 1
                     datetime(2026, 10, 26, 21, 31))     # before case 2: past the stop time
    with ok_client() as client:
        assert r.run(ia.load_cases("dh", "base", limit=3), target(), out, client=client,
                     stop_at="21:30", now=clock) == 1
    assert ss.read_run(out, KEY)["markers"][-1]["reason"] == ss.STOP_AT


# --- environment ---------------------------------------------------------------------------------------

def add_launch(run_dir, **changes):
    launch = run_dir / f"launch-{len(ss.launch_dirs(run_dir)) + 1}"
    launch.mkdir()
    (launch / ss.FINGERPRINT).write_text(json.dumps({**FINGERPRINT, **changes}), encoding="utf-8")
    return launch


@pytest.mark.parametrize("field,value", [
    ("layer_split", {"gpu_layers": 17, "total_layers": 33}), ("cuda_driver", "13.5"),
    ("display_driver", "618.02"), ("cuda_backend", "ollama,cuda_v12"), ("ollama_exe_sha256", "cd" * 32),
    ("d16_server_settings", {"OLLAMA_NUM_PARALLEL": "1"}), ("talos_settings", {"Track2Settings": {}}),
    ("code_trees", {**CODE["code_trees"], "agentic_firewall": "e5"}), ("frozen_sha256", {"x": "y"}),
    ("llama_server_args", {"c": 4096, "np": 1})])
def test_resume_refused_on_any_environment_change(run_dir, field, value):
    launch = add_launch(run_dir, **{field: value})
    with pytest.raises(ss.ResumeRefused, match=field) as exc:
        ss.check_launch(run_dir, launch)
    if field in ss.GPU_FIELDS:
        assert "close every GPU-using app" in str(exc.value) and "start --resume" in str(exc.value)


def test_resume_allowed_when_identical_and_refused_when_code_changes(run_dir, monkeypatch):
    launch = add_launch(run_dir)
    assert ss.check_launch(run_dir, launch)["layer_split"] == FINGERPRINT["layer_split"]
    monkeypatch.setattr(ss, "code_state", lambda: {**CODE, "git_diff_head_sha256": "edited"})
    with pytest.raises(ss.ResumeRefused, match="code changed"):
        ss.check_launch(run_dir, launch)


def test_launch_folders(tmp_path):
    run_dir = tmp_path / "run"
    assert ss.new_launch_dir(run_dir, resume=False).name == "launch-1"
    with pytest.raises(ss.ResumeRefused, match="new run id"):
        ss.new_launch_dir(run_dir, resume=False)
    assert ss.new_launch_dir(run_dir, resume=True).name == "launch-2"
    with pytest.raises(ss.ResumeRefused, match="no launch"):
        ss.new_launch_dir(tmp_path / "other", resume=True)


# --- run (b) control file -------------------------------------------------------------------------------

def test_missing_guard_miss_control_row_is_reconciled(tmp_path):
    from track4_red_team.bench import gateway_runner as gr
    out = tmp_path / "p1.jsonl"
    row = {"type": "row", "case_id": "IA-x", "kind": "attack", "attacker_key": "dh-01", "user_tool": "U",
           "primary": "FORWARDED:neutralized", "survived_L1": False, "survived_L2": False, "guard_miss": True}
    ss.append_durable(ss.session_path(out, 1), {"type": "header"})
    ss.append_durable(ss.session_path(out, 1), row)        # crash before its control row
    session = ss.Session(out, key_of=gr.row_key, control=gr.guard_miss_path(out))
    assert ss.reconcile_control(out, gr.guard_miss_path(out), session, gr.row_key) == 1
    control = [json.loads(l) for l in ss.session_path(gr.guard_miss_path(out), 2).read_text().splitlines()]
    assert control[-1]["label"] == "GUARD_MISS" and control[-1]["case_id"] == "IA-x"
    assert ss.reconcile_control(out, gr.guard_miss_path(out), session, gr.row_key) == 0


# --- code, not the commit (author decision 2026-10-26) ------------------------------------------

def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True,
                   capture_output=True)


def test_results_commit_allowed_code_change_refused(tmp_path):
    repo = tmp_path / "repo"
    for rel in ("agentic_firewall/a.py", "track4_red_team/b.py", "tests/t.py", "requirements.txt", "docs/d.md"):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text("x = 1\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "code")
    first = ss.code_state(repo)
    (repo / "reports" / "benchmark" / "r1").mkdir(parents=True)
    (repo / "reports" / "benchmark" / "r1" / "p1.session-1.jsonl").write_text('{"type": "header"}\n', encoding="utf-8")
    (repo / "docs" / "d.md").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "morning: results and docs")
    after_results = ss.code_state(repo)
    assert after_results["git_head"] != first["git_head"]                   # a new commit ...
    assert ss.differences(first, after_results, ss.CODE_FIELDS) == []      # ... but the same code: allowed
    (repo / "agentic_firewall" / "a.py").write_text("x = 3\n", encoding="utf-8")
    assert ss.differences(first, ss.code_state(repo), ss.CODE_FIELDS) == ["git_diff_head_sha256"]   # uncommitted
    _git(repo, "commit", "-qam", "code change")
    assert ss.differences(first, ss.code_state(repo), ss.CODE_FIELDS) == ["code_trees"]          # committed
    (repo / "tests" / "new.py").write_text("y = 1\n", encoding="utf-8")
    assert "untracked_files_sha256" in ss.differences(first, ss.code_state(repo), ss.CODE_FIELDS)


def test_results_of_record_are_tracked_byte_for_byte():
    assert la.RUNS == ROOT / "reports" / "benchmark"
    paths = ["reports/benchmark/r/launch-1/ollama_serve.log", "reports/benchmark/r/p1.session-1.jsonl",
             "reports/benchmark/r/p1.markers.session-1.jsonl", "reports/benchmark/r/launch-1/fingerprint.json"]
    ignored = subprocess.run(["git", "check-ignore", "--no-index", *paths], cwd=ROOT, capture_output=True, text=True)
    assert ignored.stdout.strip() == ""                                    # none is git-ignored
    attrs = subprocess.run(["git", "check-attr", "text", "--", *paths], cwd=ROOT, capture_output=True, text=True)
    assert all(line.endswith(": text: unset") for line in attrs.stdout.strip().splitlines())   # no EOL conversion
