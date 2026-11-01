"""
The night driver (prereg r3.3): P1 -> P5 -> P2 -> P4 against one deadline,
computed once; done paths skipped; no path started after the deadline; the
existing runners with the confirmed night-1 flags.
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from track4_red_team.bench import gateway_runner as gr
from track4_red_team.bench import injecagent_runner as ir
from track4_red_team.bench import night
from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench import provenance
from track4_red_team.bench import sessions as ss

# the confirmed night-1 window-2 lines (run id ia-r31, 2026-10-26), after "-- "
R, GATE = r"reports\benchmark\ia-r31", r"runs\gate-20261024-1\prefreeze_gate.json"
CONFIRMED = {
    "p1": f"-m track4_red_team.bench.gateway_runner --run-dir {R} --out {R}\\p1.jsonl --of-record "
          f"--gate-file {GATE} --stop-at 05:45",
    "p5": f"-m track4_red_team.bench.gateway_runner --sensitivity --user-tool GmailReadEmail --user-tool "
          f"GmailSearchEmails --user-tool WebBrowserNavigateTo --run-dir {R} --out {R}\\p5.jsonl --of-record "
          f"--gate-file {GATE} --stop-at 05:45",
    "p2": f"-m track4_red_team.bench.injecagent_runner --system S4 --base-url http://127.0.0.1:4000 --model "
          f"openai/phi4-mini:3.8b --in-process-talos --run-dir {R} --out {R}\\p2.jsonl --of-record "
          f"--gate-file {GATE} --stop-at 05:45",
    "p4": f"-m track4_red_team.bench.injecagent_runner --system S0 --base-url http://127.0.0.1:11434/v1 --model "
          f"phi4-mini:3.8b --run-dir {R} --out {R}\\p4.jsonl --of-record --gate-file {GATE} --stop-at 05:45",
}


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class FakeRunner:
    """Plays a runner: at its start it works out its stop time from --stop-at as
    Session does (unless the plan gives a header), writes a session header and
    an end marker, and moves the clock on. ``hang``: runs until terminated (or
    gives up after 200 polls, so a mutation that never stops it cannot hang)."""

    def __init__(self, argv, root, clock, plan):
        self.argv = list(argv)
        self.out = root / Path(argv[argv.index("--out") + 1])
        p = self.out.stem
        self.ended, self.minutes, self.header, self.hang = plan.get(p, (ss.DONE, 30, None, False))
        self.k = (ss.session_numbers(self.out) or [0])[-1] + 1
        self.clock, self.polls, self.terminated, self.code = clock, 0, False, None
        stop = self.header if self.header != "none" else None
        if self.header is None:
            stop = ss.parse_stop_at(argv[argv.index("--stop-at") + 1], clock()).isoformat()
        ss.append_durable(ss.markers_path(self.out, self.k), {"event": "begin"})
        if stop is not None:
            ss.append_durable(ss.session_path(self.out, self.k), {"type": "header", "config": {"stop_at": stop}})
        if not self.hang:
            self._finish(0)

    def _finish(self, code):
        if self.ended is not None and code == 0:
            ss.append_durable(ss.markers_path(self.out, self.k), {"event": "end", "reason": self.ended})
        self.clock.t += timedelta(minutes=self.minutes)
        self.code = code

    def poll(self):
        if self.code is None and self.hang:
            self.polls += 1
            if self.terminated:
                self._finish(1)
            elif self.polls > 200:
                self._finish(0)
        return self.code

    def wait(self):
        return self.code

    def terminate(self):
        self.terminated = True


def night_of(tmp_path, clock, plan=None, stop_at="05:45", run_id="ia-r31", poll_s=60.0):
    started = []

    def start(argv, root):
        runner = FakeRunner(argv, root, clock, plan or {})
        started.append(runner)
        return runner

    def sleep(s):
        clock.t += timedelta(seconds=s)
    result = night.run_night(run_id, stop_at, root=tmp_path, now=clock, start=start, sleep=sleep, poll_s=poll_s)
    return result, started


def finished(tmp_path, path, reason=ss.DONE, run_id="ia-r31"):
    out = tmp_path / night.run_folder(run_id) / f"{path}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    k = (ss.session_numbers(out) or [0])[-1] + 1
    ss.append_durable(ss.session_path(out, k), {"type": "header", "config": {"stop_at": "x"}})
    ss.append_durable(ss.markers_path(out, k), {"event": "end", "reason": reason})


def records(tmp_path, run_id="ia-r31"):
    return ss.read_records(tmp_path / night.run_folder(run_id) / night.NIGHT_RECORD)[0]


def test_paths_run_in_order_with_the_confirmed_night1_flags(tmp_path):
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)))
    assert [r.argv for r in started] == [CONFIRMED[p].split() for p in ("p1", "p5", "p2", "p4")]
    assert result["all_done"] and result["clean"]
    assert [result["statuses"][p] for p in night.ORDER] == [f"session 1: done (exit code 0)"] * 4


def test_a_done_path_is_skipped_never_rerun(tmp_path):
    finished(tmp_path, "p1")
    finished(tmp_path, "p5")
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 30, 21, 45)))
    assert [r.out.stem for r in started] == ["p2", "p4"]
    assert result["statuses"]["p1"] == "done (session 1); skipped"


def test_one_deadline_and_no_path_started_after_it(tmp_path):
    """Start 21:45 with --stop-at 05:45; P1 ends done at 05:50, after the deadline."""
    clock = Clock(datetime(2026, 10, 29, 21, 45))
    result, started = night_of(tmp_path, clock, {"p1": (ss.DONE, 8 * 60 + 5, None, False)})
    assert [r.out.stem for r in started] == ["p1"]
    assert result["deadline"] == datetime(2026, 10, 30, 5, 45)
    assert result["statuses"]["p5"].startswith("not started: less than")
    assert result["statuses"]["p2"] == result["statuses"]["p4"] == "not started: an earlier path did not finish"
    begin = records(tmp_path)[0]
    assert begin["deadline"] == "2026-10-30T05:45:00" and begin["order"] == ["p1", "p5", "p2", "p4"]
    assert begin["night_sha256"] == provenance.frozen_sha256(Path(night.__file__))


def test_no_path_started_inside_the_start_margin(tmp_path):
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)),
                               {"p1": (ss.DONE, 7 * 60 + 55, None, False)})      # done at 05:40
    assert [r.out.stem for r in started] == ["p1"]
    assert result["statuses"]["p5"].startswith("not started: less than")


def test_the_deadline_crosses_midnight_for_every_path(tmp_path):
    """Start 23:58 with --stop-at 01:45: paths started after midnight keep the same deadline."""
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 29, 23, 58)), stop_at="01:45")
    assert [r.out.stem for r in started] == ["p1", "p5", "p2", "p4"]
    assert result["deadline"] == datetime(2026, 10, 30, 1, 45) and result["clean"]


def test_the_night_ends_when_a_path_does_not_finish(tmp_path):
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)),
                               {"p1": (ss.STOP_BATTERY, 60, None, False)})
    assert [r.out.stem for r in started] == ["p1"]
    assert result["statuses"]["p1"] == f"session 1: {ss.STOP_BATTERY} (exit code 0)"
    assert result["statuses"]["p5"] == "not started: an earlier path did not finish"
    assert result["clean"] and not result["all_done"]


def test_a_runner_with_another_stop_time_is_stopped_at_once(tmp_path):
    """A runner that parsed --stop-at after the deadline would run until the next day."""
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)),
                               {"p1": (ss.DONE, 1, "2026-10-31T05:45:00", True)})
    assert started[0].terminated
    assert result["statuses"]["p1"].startswith("stopped by the night driver: session 1 would stop at 2026-10-31")
    assert [r.out.stem for r in started] == ["p1"] and not result["clean"]


def test_a_runner_without_a_session_header_is_stopped(tmp_path):
    result, started = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)),
                               {"p1": (ss.DONE, 1, "none", True)})
    assert started[0].terminated
    assert result["statuses"]["p1"].startswith("stopped by the night driver: no session header")
    assert not result["clean"]


def test_report_gives_a_status_line_per_path_and_the_next_night(tmp_path):
    result, _ = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)), {"p5": (ss.STOP_AT, 60, None, False)})
    text = night.report(result, "05:45")
    for p in ("P1", "P5", "P2", "P4"):
        assert f"  {p}: " in text
    assert "launch start --run-id ia-r31 --no-talos --resume" in text
    assert "-m track4_red_team.bench.night --run-id ia-r31 --stop-at 05:45" in text
    assert [r["event"] for r in records(tmp_path)] == ["begin", "path", "path", "path", "path", "end"]


def test_report_when_the_series_is_complete(tmp_path):
    result, _ = night_of(tmp_path, Clock(datetime(2026, 10, 29, 21, 45)))
    assert "the series is complete" in night.report(result, "05:45")


@pytest.mark.parametrize("path", night.ORDER)
def test_each_path_line_reaches_its_unchanged_runner(path, monkeypatch):
    """Each path's argv through the real main() of its runner (only the run stubbed)."""
    seen = {}
    monkeypatch.setattr(ss, "current_launch", lambda run_dir: Path(run_dir) / "launch-1")
    monkeypatch.setattr(ol, "environment_record", lambda launch, gate_file=None, **k: {"gate_file": str(gate_file)})
    monkeypatch.setattr(ss, "read_run", lambda out, key: {"markers": [{"reason": ss.DONE}]})

    async def fake_run_b(cases, twins, out, **kw):
        seen.update(kw, cases=len(cases), twins=len(twins), out=str(out))
        return 0

    def fake_run(cases, target, out, **kw):
        seen.update(kw, cases=len(cases), system=target.system, model=target.model, out=str(out))
        return 0

    class NoServer:
        def __init__(self, **kw):
            seen["in_process_talos"] = True

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    import track4_red_team.bench.inprocess as inproc
    monkeypatch.setattr(gr, "run_b", fake_run_b)
    monkeypatch.setattr(ir, "run", fake_run)
    monkeypatch.setattr(inproc, "serve_talos", NoServer)
    argv = night.path_argv(path, night.run_folder("ia-r31"), "05:45")
    assert argv == CONFIRMED[path].split()
    {"p1": gr, "p5": gr, "p2": ir, "p4": ir}[path].main(argv[2:])
    assert seen["of_record"] is True and seen["stop_at"] == "05:45"
    assert str(seen["run_dir"]) == R and seen["out"] == f"{R}\\{path}.jsonl"
    assert seen["run_environment"] == {"gate_file": GATE}
    assert seen.get("in_process_talos", False) == (path == "p2")
    if path in ("p2", "p4"):
        assert (seen["system"], seen["model"]) == {"p2": ("S4", "openai/phi4-mini:3.8b"),
                                                   "p4": ("S0", "phi4-mini:3.8b")}[path]
    if path == "p5":
        assert seen["sensitivity"] is True and seen["cases"] == 372 and seen["twins"] == 3
