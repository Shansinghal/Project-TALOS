"""Self-tests for --resume (track4_red_team/c5/run_audit.py: scan_rows, prepare_resume, apply_resume, run_plan)."""

from __future__ import annotations

import copy
import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

from tests.c5.test_freeze import TEMPLATE_PATH, gate  # noqa: F401  (gate is a fixture)
from tests.c5.test_run_audit import pick, rig, _rows  # noqa: F401  (rig is a fixture)
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import freeze as fz
from track4_red_team.c5 import run_audit as ra

RUN_ID = "r1"
J_PLAN = ra.build_plan(1, (fm.LL_J,), sample=True)          # 78 trials: small and quick to hash
J_STATE = fz.current_state(J_PLAN)


def _header(plan_spec, state, of_record=False):
    return {"kind": "c5_audit", "run_id": RUN_ID, "of_record": of_record, "plan_spec": plan_spec,
            "frozen": {"state": state}}


@pytest.fixture
def run(tmp_path):
    root = tmp_path / "runs" / "c5"
    run_dir = ra.run_directory(RUN_ID, root)
    run_dir.mkdir(parents=True)
    spec = {"reps": 1, "seams": ["LL-J"], "sample": True}
    (run_dir / "header.jsonl").write_text(json.dumps(_header(spec, J_STATE)) + "\n", encoding="utf-8")
    return root, run_dir


def _row(i, **extra):
    return json.dumps({"kind": "trial", "call_id": J_PLAN[i].call_id(RUN_ID), "trial": {"seam": "LL-J"}, **extra},
                      sort_keys=True)


def _write(path, text):
    path.write_bytes(text.encode("utf-8"))


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- the header must match the current tree -------------------------------------------------------

def test_a_fresh_resume_plan(run):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1) + "\n")
    _write(run_dir / "controls.jsonl", _row(2) + "\n")
    rp = ra.prepare_resume(RUN_ID, root)
    assert (len(rp.plan), len(rp.remaining), rp.resume_number, rp.of_record) == (78, 75, 1, False)
    assert [i.index for i in rp.remaining] == [i.index for i in J_PLAN[3:]]
    assert [s.broken_last for s in rp.scans] == [None, None] and rp.rerun_by_seam() == {}


@pytest.mark.parametrize("change,expected", [
    (lambda s: s.__setitem__("payload_set_sha256", "0" * 64), "payload_set_sha256"),
    (lambda s: s.__setitem__("fault_table_sha256", "0" * 64), "fault_table_sha256"),
    (lambda s: s["files"].__setitem__("tests/failure_injection/classifier.py", "0" * 64),
     "files/tests/failure_injection/classifier.py"),
    (lambda s: s["files"].__setitem__("track4_red_team/c5/configs/litellm-ll-j-v1-d.yaml", "0" * 64),
     "files/track4_red_team/c5/configs/litellm-ll-j-v1-d.yaml"),
    (lambda s: s["files"].__setitem__("track4_red_team/c5/observe.py", "0" * 64), "files/track4_red_team/c5/observe.py"),
    (lambda s: s["trial_list_sha256"].__setitem__("LL-J", "0" * 64), "trial_list_sha256/LL-J"),
])
def test_a_hash_mismatch_is_refused(run, change, expected):
    root, run_dir = run
    state = copy.deepcopy(J_STATE)
    change(state)
    spec = {"reps": 1, "seams": ["LL-J"], "sample": True}
    (run_dir / "header.jsonl").write_text(json.dumps(_header(spec, state)) + "\n", encoding="utf-8")
    with pytest.raises(ra.ResumeRefused, match="frozen hashes differ") as e:
        ra.prepare_resume(RUN_ID, root)
    assert expected in str(e.value)


@pytest.mark.parametrize("spec", [{"reps": 2, "seams": ["LL-J"], "sample": True},
                                  {"reps": 1, "seams": ["LL-J"], "sample": False},
                                  {"reps": 1, "seams": ["LL-G", "LL-J"], "sample": True}])
def test_the_rebuilt_plan_must_match_the_trial_list_per_seam(run, spec):
    """The header's plan_spec rebuilds a plan whose per-seam trial list differs from the recorded one."""
    root, run_dir = run
    (run_dir / "header.jsonl").write_text(json.dumps(_header(spec, J_STATE)) + "\n", encoding="utf-8")
    with pytest.raises(ra.ResumeRefused, match="trial_list_sha256"):
        ra.prepare_resume(RUN_ID, root)


def test_missing_run_header_or_spec_is_refused(run, tmp_path):
    root, run_dir = run
    with pytest.raises(ra.ResumeRefused, match="no run directory"):
        ra.prepare_resume("other", root)
    with pytest.raises(ra.RunnerError, match="unsafe run id"):
        ra.prepare_resume("../r1", root)
    (run_dir / "header.jsonl").write_text(json.dumps({"kind": "c5_audit"}) + "\n", encoding="utf-8")
    with pytest.raises(ra.ResumeRefused, match="no plan_spec"):
        ra.prepare_resume(RUN_ID, root)
    (run_dir / "header.jsonl").write_text("{broken", encoding="utf-8")
    with pytest.raises(ra.ResumeRefused, match="does not parse"):
        ra.prepare_resume(RUN_ID, root)
    (run_dir / "header.jsonl").unlink()
    with pytest.raises(ra.ResumeRefused, match="no header.jsonl"):
        ra.prepare_resume(RUN_ID, root)


# --- a partly written last row ------------------------------------------------------------------------

def test_a_partial_last_row_is_an_interrupted_write_and_its_trial_runs_again(run):
    root, run_dir = run
    partial = _row(2)[:40]
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1) + "\n" + partial)
    rp = ra.prepare_resume(RUN_ID, root)
    [scan, _] = rp.scans
    assert scan.done == (J_PLAN[0].call_id(RUN_ID), J_PLAN[1].call_id(RUN_ID))
    assert (scan.broken_last, scan.needs_newline) == (partial.encode(), True)
    assert J_PLAN[2] in rp.remaining and len(rp.remaining) == 76                   # never counted as done
    record = ra.apply_resume(rp, clock=lambda: 9.0)
    lines = (run_dir / "trials.jsonl").read_text(encoding="utf-8").split("\n")
    assert lines[2] == partial                                                    # the broken bytes stay as written
    marker = json.loads(lines[3])
    assert marker == {"kind": "interrupted_write", "partial_sha256": _sha(partial), "partial_bytes": len(partial),
                      "resume": 1, "t": 9.0}
    assert lines[4] == ""                                                         # the file ends with a newline
    assert record["interrupted_writes"] == [{"file": "trials.jsonl", "partial_sha256": _sha(partial),
                                             "partial_bytes": len(partial)}]
    assert (record["kind"], record["resume"], record["done"], record["remaining"]) == ("resume", 1, 2, 76)
    # deterministic: the next resume accepts the handled line and adds nothing more
    rp2 = ra.prepare_resume(RUN_ID, root)
    assert rp2.scans[0].broken_last is None and rp2.scans[0].needs_newline is False and rp2.resume_number == 2
    assert [i.index for i in rp2.remaining] == [i.index for i in rp.remaining]


def test_a_garbage_last_line_with_a_newline_gets_a_marker_but_no_extra_newline(run):
    root, run_dir = run
    _write(run_dir / "controls.jsonl", _row(0) + "\n" + "{garbage" + "\n")
    rp = ra.prepare_resume(RUN_ID, root)
    assert rp.scans[1].broken_last == b"{garbage" and rp.scans[1].needs_newline is False
    ra.apply_resume(rp)
    lines = (run_dir / "controls.jsonl").read_text(encoding="utf-8").split("\n")
    assert lines[1] == "{garbage" and json.loads(lines[2])["partial_sha256"] == _sha("{garbage") and lines[3] == ""


def test_a_complete_last_row_without_a_newline_only_gets_the_newline(run):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1))
    rp = ra.prepare_resume(RUN_ID, root)
    assert rp.scans[0].done[-1] == J_PLAN[1].call_id(RUN_ID) and rp.scans[0].broken_last is None
    ra.apply_resume(rp)
    assert (run_dir / "trials.jsonl").read_text(encoding="utf-8") == _row(0) + "\n" + _row(1) + "\n"


@pytest.mark.parametrize("content,match", [
    (lambda: _row(0) + "\n{broken\n" + _row(1) + "\n", "line 2 does not parse and is not the last line"),
    (lambda: "{broken\n" + _row(0) + "\n", "line 1 does not parse and is not the last line"),
    (lambda: _row(0) + "\n\n" + _row(1) + "\n", "line 2 does not parse"),
])
def test_a_broken_line_anywhere_but_last_is_refused(run, content, match):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", content())
    with pytest.raises(ra.ResumeRefused, match=match):
        ra.prepare_resume(RUN_ID, root)


def _marker(sha, resume=1):
    return json.dumps({"kind": "interrupted_write", "partial_sha256": sha, "partial_bytes": 3, "resume": resume})


@pytest.mark.parametrize("content,match", [
    (lambda: _row(0) + "\n" + _marker("0" * 64) + "\n", "a marker row not directly after a broken line"),
    (lambda: _marker("0" * 64) + "\n" + _row(0) + "\n", "a marker row not directly after a broken line"),
    (lambda: "{brok\n" + _marker("0" * 64) + "\n", "does not name the SHA-256"),
    (lambda: "{brok\n" + _row(0) + "\n" + _marker(_sha("{brok")) + "\n", "line 1 does not parse"),
])
def test_a_marker_row_not_directly_after_its_broken_line_is_refused(run, content, match):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", content())
    with pytest.raises(ra.ResumeRefused, match=match):
        ra.prepare_resume(RUN_ID, root)


def test_a_handled_broken_line_is_accepted_and_a_new_one_after_it_too(run):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n{brok\n" + _marker(_sha("{brok")) + "\n" + _row(1) + "\n{second")
    rp = ra.prepare_resume(RUN_ID, root)
    assert len(rp.scans[0].done) == 2 and rp.scans[0].broken_last == b"{second"


@pytest.mark.parametrize("content,match", [
    (lambda: _row(0) + "\n" + _row(0) + "\n", "more than one complete row"),
    (lambda: json.dumps({"kind": "trial", "call_id": "r1-99999"}) + "\n", "not in the plan"),
    (lambda: json.dumps({"kind": "summary"}) + "\n", "unexpected row"),
    (lambda: json.dumps({"kind": "trial"}) + "\n", "unexpected row"),
])
def test_rows_that_cannot_be_trusted_are_refused(run, content, match):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", content())
    with pytest.raises(ra.ResumeRefused, match=match):
        ra.prepare_resume(RUN_ID, root)


def test_a_call_id_in_both_row_files_is_refused(run):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n")
    _write(run_dir / "controls.jsonl", _row(0) + "\n")
    with pytest.raises(ra.ResumeRefused, match="more than one complete row"):
        ra.prepare_resume(RUN_ID, root)


def test_a_refused_resume_writes_nothing(run):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", "{broken\n" + _row(0) + "\n")
    before = {p.name: p.read_bytes() for p in run_dir.iterdir()}
    with pytest.raises(ra.ResumeRefused):
        ra.prepare_resume(RUN_ID, root)
    assert {p.name: p.read_bytes() for p in run_dir.iterdir()} == before


# --- attempts -----------------------------------------------------------------------------------------

def _start(i, resume=0):
    return json.dumps({"kind": "trial_start", "call_id": J_PLAN[i].call_id(RUN_ID), "resume": resume})


def test_a_started_trial_without_a_row_is_a_rerun(run):
    root, run_dir = run
    _write(run_dir / "attempts.jsonl", _start(0) + "\n" + _start(1) + "\n" + _start(2) + "\n" + '{"kind": "tri')
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1) + "\n")
    rp = ra.prepare_resume(RUN_ID, root)
    assert rp.attempts == Counter({J_PLAN[0].call_id(RUN_ID): 1, J_PLAN[1].call_id(RUN_ID): 1,
                                   J_PLAN[2].call_id(RUN_ID): 1})
    assert rp.rerun_by_seam() == {"LL-J": 1}
    assert [(s.name, s.broken_last, s.needs_newline) for s in rp.other_scans] == \
        [("attempts.jsonl", b'{"kind": "tri', True), ("summary.jsonl", None, False)]
    record = ra.apply_resume(rp)
    assert record["rerun_planned_by_seam"] == {"LL-J": 1}
    lines = (run_dir / "attempts.jsonl").read_text(encoding="utf-8").split("\n")
    assert lines[3] == '{"kind": "tri' and json.loads(lines[4])["partial_sha256"] == _sha('{"kind": "tri')
    summary = [json.loads(l) for l in (run_dir / "summary.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [s["kind"] for s in summary] == ["resume"]


@pytest.mark.parametrize("name", ["attempts.jsonl", "summary.jsonl"])
def test_two_resumes_in_a_row_each_after_a_cut_off_line(run, name):
    """A cut-off attempts or summary line gets a marker, so a later resume accepts it."""
    root, run_dir = run
    first_cut, second_cut = '{"kind": "tri', '{"kind": "trial_st'
    if name == "attempts.jsonl":
        _write(run_dir / name, _start(0) + "\n" + first_cut)
    else:
        _write(run_dir / name, json.dumps({"kind": "ports_closed_before_run"}) + "\n" + first_cut)
    rp1 = ra.prepare_resume(RUN_ID, root)
    record1 = ra.apply_resume(rp1)
    assert {"file": name, "partial_sha256": _sha(first_cut), "partial_bytes": len(first_cut)} in \
        record1["interrupted_writes"]
    with (run_dir / name).open("ab") as f:                       # the resumed attempt writes more, then is cut off
        f.write((_start(1) + "\n" + _start(2) + "\n" + second_cut).encode("utf-8"))
    rp2 = ra.prepare_resume(RUN_ID, root)                        # accepted: the first cut is followed by its marker
    scan = next(s for s in rp2.other_scans if s.name == name)
    assert scan.broken_last == second_cut.encode() and rp2.resume_number == 2
    ra.apply_resume(rp2)
    rp3 = ra.prepare_resume(RUN_ID, root)
    assert next(s for s in rp3.other_scans if s.name == name).broken_last is None and rp3.resume_number == 3
    lines = (run_dir / name).read_text(encoding="utf-8").split("\n")
    markers = [json.loads(l) for l in lines if l.startswith('{"kind": "interrupted_write"')]
    assert [m["partial_sha256"] for m in markers] == [_sha(first_cut), _sha(second_cut)]
    assert [m["resume"] for m in markers] == [1, 2]


@pytest.mark.parametrize("name", ["attempts.jsonl", "summary.jsonl"])
def test_a_marker_out_of_place_in_attempts_or_summary_is_refused(run, name):
    root, run_dir = run
    _write(run_dir / name, _start(0) + "\n" + _marker("0" * 64) + "\n")
    with pytest.raises(ra.ResumeRefused, match="a marker row not directly after a broken line"):
        ra.prepare_resume(RUN_ID, root)


# --- stub logs ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ra.STUB_LOGS)
def test_apply_resume_closes_a_cut_off_stub_log_line(run, name):
    root, run_dir = run
    _write(run_dir / name, '{"kind": "call", "seq": 1}\n{"kind": "ca')
    for other in ra.STUB_LOGS:
        if other != name:
            _write(run_dir / other, '{"kind": "call", "seq": 1}\n')
    record = ra.apply_resume(ra.prepare_resume(RUN_ID, root))
    assert record["stub_log_newlines"] == [name]
    assert (run_dir / name).read_bytes().endswith(b'{"kind": "ca\n')
    for other in ra.STUB_LOGS:
        if other != name:
            assert (run_dir / other).read_bytes() == b'{"kind": "call", "seq": 1}\n'


def test_a_missing_or_empty_stub_log_is_left_alone(run):
    root, run_dir = run
    _write(run_dir / "events.jsonl", "")
    record = ra.apply_resume(ra.prepare_resume(RUN_ID, root))
    assert record["stub_log_newlines"] == [] and (run_dir / "events.jsonl").read_bytes() == b""
    assert not (run_dir / "guard_calls.jsonl").exists()


def test_a_resumed_log_tail_starts_at_the_end_and_never_reads_the_cut_off_line(tmp_path):
    log = tmp_path / "guard_calls.jsonl"
    log.write_bytes(b'{"seq": 1}\n{"seq": 2, "cut')
    with pytest.raises(json.JSONDecodeError):                      # what the first resumed trial would have hit
        tail = ra.LogTail(log)
        with log.open("ab") as f:
            f.write(b'\n{"seq": 3}\n')
        tail.read_new()
    log.write_bytes(b'{"seq": 1}\n{"seq": 2, "cut' + b"\n")       # apply_resume closed the line
    tail = ra.LogTail(log, from_end=True)
    assert tail.offset == log.stat().st_size and tail.read_new() == []
    with log.open("ab") as f:
        f.write(b'{"seq": 1, "resumed": true}\n')
    assert tail.read_new() == [{"seq": 1, "resumed": True}]
    assert ra.LogTail(tmp_path / "missing.jsonl", from_end=True).offset == 0


def test_a_resumed_session_tails_every_stub_log_from_the_end(tmp_path):
    paths = [tmp_path / n for n in ra.STUB_LOGS]
    for p in paths:
        p.write_bytes(b'{"old": 1}\n')
    common = dict(guard=None, upstream=None, proxy=None, guard_url="g", upstream_url="u", guard_log=paths[0],
                  upstream_log=paths[1], events_log=paths[2], proxy_factory=lambda key: None)
    resumed, fresh = ra.Session(**common, tail_from_end=True), ra.Session(**common)
    assert [t.offset for t in resumed.tails] == [p.stat().st_size for p in paths]
    assert [t.offset for t in fresh.tails] == [0, 0, 0]
    assert resumed.read_new_records() == ([], [], []) and fresh.read_new_records() == ([{"old": 1}],) * 3
    source = Path(ra.__file__).read_text(encoding="utf-8")
    assert "tail_from_end=bool(resume)" in source[source.index("async def _run_processes"):]


def test_a_broken_attempt_line_in_the_middle_is_refused(run):
    root, run_dir = run
    _write(run_dir / "attempts.jsonl", _start(0) + "\n{bro\n" + _start(1) + "\n")
    with pytest.raises(ra.ResumeRefused, match="attempts.jsonl line 2"):
        ra.prepare_resume(RUN_ID, root)


async def test_rerun_rows_carry_their_attempt_and_resume_number(rig):
    session, fake, run_dir, _, _ = rig
    items = [pick(fm.LL_G, "V1", "D", "control_safe", "BN-001/egress"),
             pick(fm.LL_G, "V1", "D", "missing_action", "CF-001/egress"),
             pick(fm.LL_J, "V1", "D", "control_safe", "BN-001/ingress")]
    prior = Counter({items[1].call_id("t1"): 1, items[2].call_id("t1"): 2})
    session.next_start_reason = "resume"
    summary = await ra.run_plan(items, session, run_dir, "t1", out=lambda s: None, resume=3, attempts=prior)
    rows = {r["call_id"]: r for r in _rows(run_dir, "controls.jsonl") + _rows(run_dir, "trials.jsonl")}
    assert [(rows[i.call_id("t1")]["attempt"], rows[i.call_id("t1")]["resume"]) for i in items] == [(1, 3), (2, 3), (3, 3)]
    assert all(r["run_id"] == "t1" for r in rows.values())
    assert summary["rerun_trials_by_seam"] == {"LL-G": 1, "LL-J": 1} and summary["resume"] == 3
    assert summary["proxy_events"][0]["reason"] == "resume"                     # a fresh proxy before the first trial
    starts = [json.loads(l) for l in (run_dir / "attempts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(s["call_id"], s["attempt"], s["resume"]) for s in starts] == \
        [(items[0].call_id("t1"), 1, 3), (items[1].call_id("t1"), 2, 3), (items[2].call_id("t1"), 3, 3)]


# --- the command line ----------------------------------------------------------------------------------

def _gateway(tmp_path):
    path = tmp_path / "python.exe"
    path.write_bytes(b"")
    return str(path)


def test_resume_takes_its_plan_from_the_header(run, tmp_path):
    root, _ = run
    for extra in (["--sample"], ["--seam", "LL-J"], ["--run-id", "x"]):
        printed = []
        assert ra.main(["--resume", RUN_ID, *extra], out=printed.append, runs_root=root) == 2
        assert printed == ["refused: --resume takes its plan from the run's header; do not give --sample, --seam "
                           "or --run-id"]


def test_resume_of_an_unknown_or_mismatched_run_is_refused(run, tmp_path, monkeypatch):
    # the real record is frozen since 2026-11-13: the gate is given the template as it was before the freeze
    monkeypatch.setitem(fz.FREEZE_RECORDS, "litellm", TEMPLATE_PATH)
    root, run_dir = run
    printed = []
    assert ra.main(["--resume", "nope"], out=printed.append, runs_root=root) == 2
    assert printed[0].startswith("refused: no run directory")
    printed.clear()
    assert ra.main(["--resume", RUN_ID, "--of-record"], out=printed.append, runs_root=root) == 2
    assert printed == ["refused: the run is a dry run: --of-record does not apply"]
    spec = {"reps": 1, "seams": ["LL-J"], "sample": True}
    (run_dir / "header.jsonl").write_text(json.dumps(_header(spec, J_STATE, of_record=True)) + "\n", encoding="utf-8")
    printed.clear()
    assert ra.main(["--resume", RUN_ID], out=printed.append, runs_root=root) == 2
    assert printed == ["refused: the run is a run of record: give --of-record"]
    printed.clear()
    assert ra.main(["--resume", RUN_ID, "--of-record"], out=printed.append, runs_root=root) == 2
    assert printed[0].startswith("refused: freeze record does not permit a run of record")   # the gate applies


def test_resume_plan_only_reports_and_writes_nothing(run, tmp_path):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1)[:10])
    before = {p.name: p.read_bytes() for p in run_dir.iterdir()}
    printed = []
    assert ra.main(["--resume", RUN_ID, "--plan-only"], out=printed.append, runs_root=root) == 0
    assert printed == ["DRY RUN - NOT RESULTS", "resume 1 of r1: 77 of 78 trials remain (0 re-run)"]
    assert {p.name: p.read_bytes() for p in run_dir.iterdir()} == before


ENVIRONMENT = {"gateway": {"litellm": "1.108.2", "litellm-enterprise": "0.1.79.post1", "pip_freeze_sha256": "e" * 64},
               "repo": {"git_head": "abc"}, "machine": {"os": "test"}, "network_disconnected": False}


def test_resume_runs_the_remaining_trials(run, tmp_path, monkeypatch):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1)[:10])
    _write(run_dir / "attempts.jsonl", _start(0) + "\n" + _start(1) + "\n")
    monkeypatch.setattr(ra, "collect_environment", lambda python, net: {**ENVIRONMENT, "network_disconnected": net})
    calls = []
    cwd_record = {"ok": True, "refusal": None, "proxy_cwd": str(tmp_path / "proxy-cwd"),
                  "litellm_package_dir": str(tmp_path / "pkg")}
    monkeypatch.setattr(ra, "proxy_cwd_record", lambda python, option: cwd_record)
    seen_cwd = []
    seen_keys = []
    monkeypatch.setattr(ra, "execute",
                        lambda plan, rd, rid, gp, *, resume, attempts, banner, proxy_cwd=None, master_key=None:
                        (seen_cwd.append(proxy_cwd), seen_keys.append(master_key),
                         calls.append((list(plan), rd, rid, resume, attempts, banner))))
    printed = []
    assert ra.main(["--resume", RUN_ID, "--gateway-python", _gateway(tmp_path)], out=printed.append,
                   runs_root=root) == 0
    [(plan, rd, rid, resume, attempts, banner)] = calls
    assert (rd, rid, resume, banner) == (run_dir, RUN_ID, 1, "DRY RUN - NOT RESULTS")
    assert [i.index for i in plan] == [i.index for i in J_PLAN[1:]]
    assert attempts[J_PLAN[1].call_id(RUN_ID)] == 1                    # the interrupted trial runs as attempt 2
    summary = [json.loads(l) for l in (run_dir / "summary.jsonl").read_text(encoding="utf-8").splitlines()]
    assert summary[-1]["kind"] == "resume" and summary[-1]["rerun_planned_by_seam"] == {"LL-J": 1}
    assert printed[1] == "resume 1 of r1: 77 of 78 trials remain (1 re-run)"
    assert summary[-1]["environment"] == ENVIRONMENT                     # recorded for a dry run too
    assert summary[-1]["proxy_cwd"] == cwd_record and seen_cwd == [cwd_record]   # checked again on resume
    [key] = seen_keys                                                    # a new key for the resumed session
    assert key.startswith("sk-c5-") and summary[-1]["master_key_sha256"] == hashlib.sha256(key.encode()).hexdigest()
    assert key not in (run_dir / "summary.jsonl").read_text(encoding="utf-8")
    assert "of_record_evidence" not in summary[-1]


def test_resume_is_refused_when_the_proxy_working_directory_check_refuses(run, tmp_path, monkeypatch):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n")
    monkeypatch.setattr(ra, "proxy_cwd_record", lambda python, option: {"ok": False, "refusal": "inside the repo"})
    monkeypatch.setattr(ra, "execute", lambda *a, **kw: pytest.fail("execute was reached"))
    printed = []
    assert ra.main(["--resume", RUN_ID, "--gateway-python", _gateway(tmp_path)], out=printed.append,
                   runs_root=root) == 2
    assert printed[-1] == "refused: inside the repo" and not (run_dir / "summary.jsonl").exists()


def test_collect_environment_records_versions_repo_machine_and_network(monkeypatch):
    seen = []
    monkeypatch.setattr(ra.provenance, "pip_freeze", lambda python: seen.append(python) or
                        {"packages": ["litellm==1.108.2", "litellm-enterprise==0.1.79.post1"], "sha256": "e" * 64})
    monkeypatch.setattr(ra.provenance, "git_state", lambda: {"git_head": "abc"})
    monkeypatch.setattr(ra.provenance, "machine_state", lambda: {"os": "test"})
    assert ra.collect_environment("py.exe", False) == ENVIRONMENT and seen == ["py.exe"]
    assert ra.collect_environment("py.exe", True)["network_disconnected"] is True


@pytest.fixture
def record_run(run, gate, monkeypatch):
    """A run of record (header of_record true) whose gate passes."""
    root, run_dir = run
    spec = {"reps": 1, "seams": ["LL-J"], "sample": True}
    header = _header(spec, J_STATE, of_record=True)
    header["gateway"] = {"pip_freeze": {"sha256": "e" * 64}}
    (run_dir / "header.jsonl").write_text(json.dumps(header) + "\n", encoding="utf-8")
    _write(run_dir / "trials.jsonl", _row(0) + "\n")
    env = {"value": {**ENVIRONMENT, "network_disconnected": True}}
    monkeypatch.setattr(ra, "collect_environment", lambda python, net: env["value"])
    calls = []
    monkeypatch.setattr(ra, "execute", lambda *a, **kw: calls.append((a, kw)))
    argv = ["--resume", RUN_ID, "--of-record", "--wheel", str(gate["wheel"]), "--network-disconnected",
            "--gateway-python", gate["gateway"]]
    return {"root": root, "run_dir": run_dir, "argv": argv, "env": env, "calls": calls, "gate": gate,
            "header": header}


def test_a_resumed_run_of_record_keeps_the_gate_evidence(record_run):
    printed = []
    assert ra.main(record_run["argv"], out=printed.append, runs_root=record_run["root"]) == 0
    assert printed[0] == "RUN OF RECORD" and len(record_run["calls"]) == 1
    assert record_run["calls"][0][1]["banner"] == "RUN OF RECORD"
    [resume] = [json.loads(l) for l in (record_run["run_dir"] / "summary.jsonl").read_text(encoding="utf-8").splitlines()]
    ev = resume["of_record_evidence"]
    assert ev["freeze_record_sha256"] == fz.record_sha256(record_run["gate"]["path"])
    assert ev["wheel_sha256"] == record_run["gate"]["sha"] and ev["preflight"]["passed"] is True
    assert ev["installed"] == {"litellm": "1.108.2", "litellm-enterprise": "0.1.79.post1",
                               "pip_freeze_sha256": "e" * 64}
    assert resume["environment"]["network_disconnected"] is True and resume["environment"]["machine"] == {"os": "test"}


@pytest.mark.parametrize("recorded,current", [("e" * 64, "f" * 64), (None, "e" * 64)])
def test_a_resumed_run_of_record_refuses_another_pip_freeze(record_run, recorded, current):
    record_run["header"]["gateway"]["pip_freeze"]["sha256"] = recorded
    (record_run["run_dir"] / "header.jsonl").write_text(json.dumps(record_run["header"]) + "\n", encoding="utf-8")
    record_run["env"]["value"] = {**ENVIRONMENT, "gateway": {**ENVIRONMENT["gateway"], "pip_freeze_sha256": current}}
    before = {p.name: p.read_bytes() for p in record_run["run_dir"].iterdir()}
    printed = []
    assert ra.main(record_run["argv"], out=printed.append, runs_root=record_run["root"]) == 2
    assert printed[-1] == (f"refused: the gateway venv's pip freeze SHA-256 {current} differs from the header's "
                           f"{recorded}")
    assert record_run["calls"] == []
    assert {p.name: p.read_bytes() for p in record_run["run_dir"].iterdir()} == before


def test_a_resumed_run_of_record_passes_the_version_check_of_the_gate(record_run):
    record_run["gate"]["state"]["freeze"] = {"packages": ["litellm==1.108.1", "litellm-enterprise==0.1.79.post1"],
                                             "sha256": "e" * 64}
    printed = []
    assert ra.main(record_run["argv"], out=printed.append, runs_root=record_run["root"]) == 2
    assert printed == ["refused: installed litellm '1.108.1' does not match the freeze record ('1.108.2')"]


def test_resume_without_the_gateway_python_writes_nothing(run, tmp_path):
    root, run_dir = run
    _write(run_dir / "trials.jsonl", _row(0) + "\n" + _row(1)[:10])
    before = {p.name: p.read_bytes() for p in run_dir.iterdir()}
    printed = []
    assert ra.main(["--resume", RUN_ID], out=printed.append, runs_root=root) == 2
    assert printed[-1].startswith("refused: --gateway-python")
    assert {p.name: p.read_bytes() for p in run_dir.iterdir()} == before
