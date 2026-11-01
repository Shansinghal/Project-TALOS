"""
Night driver for a run of record (prereg r3.3).

One command runs the paths in the order P1 -> P5 -> P2 -> P4 against ONE
deadline, computed once at start as an absolute datetime: the next occurrence
of ``--stop-at`` (``sessions.parse_stop_at``). Each path's runner is the
existing one, unchanged, started as its own process with the confirmed night-1
flags (``--stop-at`` is the deadline's HH:MM). For each path, in order:

* its last session ended "done": skipped (never re-run);
* an earlier path did not finish this night: not started;
* less than ``START_MARGIN`` before the deadline: not started, and the night ends;
* otherwise the runner resumes the path where it stopped. The night goes on to
  the next path only if this one ended "done"; any other ending (stop time,
  battery, a crash) ends the night.

A runner works out its stop time again from HH:MM when its session starts, so
the driver checks that the session header carries the deadline itself and stops
the runner at once if not (a stop time a day late); likewise if no session
header appears within ``HEADER_WAIT``. Each night appends its record to
``<run-dir>\\night.jsonl`` (the deadline, this module's SHA-256, one line per
path) and prints a status line per path and the commands for the next night.

From window 2 (window 1: ``bench.launch start --run-id <id> --no-talos``, with
``--resume`` on later nights):

    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- \
        -m track4_red_team.bench.night --run-id <id> --stop-at 05:45
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from track4_red_team.bench import provenance
from track4_red_team.bench import sessions as ss

ROOT = Path(__file__).resolve().parents[2]
ORDER = ("p1", "p5", "p2", "p4")
GATE_FILE = Path("runs") / "gate-20261024-1" / "prefreeze_gate.json"      # gate run 2, PASS (F-ENV-11)
GATEWAY_RUNNER = "track4_red_team.bench.gateway_runner"
AGENT_RUNNER = "track4_red_team.bench.injecagent_runner"
# path -> (runner, its flags before the common ones), as in the confirmed night-1 lines
PATHS = {
    "p1": (GATEWAY_RUNNER, []),
    "p5": (GATEWAY_RUNNER, ["--sensitivity", "--user-tool", "GmailReadEmail", "--user-tool", "GmailSearchEmails",
                            "--user-tool", "WebBrowserNavigateTo"]),
    "p2": (AGENT_RUNNER, ["--system", "S4", "--base-url", "http://127.0.0.1:4000", "--model", "openai/phi4-mini:3.8b",
                          "--in-process-talos"]),
    "p4": (AGENT_RUNNER, ["--system", "S0", "--base-url", "http://127.0.0.1:11434/v1", "--model", "phi4-mini:3.8b"]),
}
START_MARGIN = timedelta(minutes=10)     # covers a runner's start-up (P2 starts Talos in process)
HEADER_WAIT = timedelta(minutes=15)      # a runner with no session header by then is stopped
NIGHT_RECORD = "night.jsonl"
KILLED = "killed (no end marker)"


def run_folder(run_id: str) -> Path:
    """Relative to the repository root, as the night-1 lines give it."""
    return Path("reports") / "benchmark" / run_id


def path_argv(path: str, run_dir: Path, stop_at: str) -> List[str]:
    runner, flags = PATHS[path]
    return ["-m", runner, *flags, "--run-dir", str(run_dir), "--out", str(run_dir / f"{path}.jsonl"),
            "--of-record", "--gate-file", str(GATE_FILE), "--stop-at", stop_at]


def path_status(out: Path) -> Tuple[Optional[int], Optional[str]]:
    """(last session, how it ended): "done", a stop reason, KILLED, or (None, None) if never run."""
    numbers = ss.session_numbers(out)
    if not numbers:
        return None, None
    markers, _ = ss.read_records(ss.markers_path(out, numbers[-1]))
    ends = [m for m in markers if m.get("event") == "end"]
    return numbers[-1], ends[-1].get("reason") if ends else KILLED


def header_stop_at(out: Path, k: int) -> Optional[str]:
    """The stop time in session k's header (None while the header is not written)."""
    records, _ = ss.read_records(ss.session_path(out, k))
    header = next((r for r in records if r.get("type") == "header"), None)
    return (header.get("config") or {}).get("stop_at") if header else None


def _start(argv: Sequence[str], root: Path) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, *argv], cwd=root)


def run_path(path: str, run_dir: Path, deadline: datetime, *, root: Path, now: Callable[[], datetime],
             start: Callable[[Sequence[str], Path], Any], sleep: Callable[[float], None],
             poll_s: float) -> Tuple[str, bool, bool]:
    """Run one path's runner until it exits: (status line, whether the path is done,
    whether it ended cleanly: done, the stop time or battery, not a crash or a driver stop)."""
    out = root / run_dir / f"{path}.jsonl"
    before = (ss.session_numbers(out) or [0])[-1]
    started = now()
    proc = start(path_argv(path, run_dir, deadline.strftime("%H:%M")), root)
    stopped: Optional[str] = None
    checked = False
    while True:
        running = proc.poll() is None
        k = (ss.session_numbers(out) or [0])[-1]
        got = header_stop_at(out, k) if k > before else None
        if not checked and got is not None:
            checked = True
            if got != deadline.isoformat():
                stopped = f"stopped by the night driver: session {k} would stop at {got}, not at the deadline"
        if running and not checked and stopped is None and now() - started > HEADER_WAIT:
            stopped = f"stopped by the night driver: no session header after {HEADER_WAIT}"
        if not running:
            break
        if stopped is not None:
            proc.terminate()
        sleep(poll_s)
    code = proc.wait()
    if stopped is not None:
        return stopped, False, False
    k, ended = path_status(out)
    if k is None or k == before:
        return f"did not start (exit code {code})", False, False
    clean = code == 0 and ended in (ss.DONE, ss.STOP_AT, ss.STOP_BATTERY, ss.STOP_POWER_UNKNOWN)
    return f"session {k}: {ended} (exit code {code})", ended == ss.DONE and code == 0, clean


def run_night(run_id: str, stop_at: str, *, root: Path = ROOT, now: Callable[[], datetime] = datetime.now,
              start: Callable[[Sequence[str], Path], Any] = _start, sleep: Callable[[float], None] = time.sleep,
              poll_s: float = 5.0) -> Dict[str, Any]:
    run_dir = run_folder(run_id)
    deadline = ss.parse_stop_at(stop_at, now())                  # once, absolute: never recomputed per path
    record = root / run_dir / NIGHT_RECORD
    record.parent.mkdir(parents=True, exist_ok=True)
    ss.append_durable(record, {"event": "begin", "run_id": run_id, "started": now().isoformat(),
                               "stop_at": stop_at, "deadline": deadline.isoformat(), "order": list(ORDER),
                               "night_sha256": provenance.frozen_sha256(Path(__file__))})
    statuses: Dict[str, str] = {}
    go_on, clean = True, True
    for path in ORDER:
        k, ended = path_status(root / run_dir / f"{path}.jsonl")
        if ended == ss.DONE:
            statuses[path] = f"done (session {k}); skipped"
        elif not go_on:
            statuses[path] = "not started: an earlier path did not finish"
        elif now() + START_MARGIN >= deadline:
            statuses[path] = f"not started: less than {START_MARGIN} before the deadline {deadline:%Y-%m-%d %H:%M}"
            go_on = False
        else:
            statuses[path], go_on, ok = run_path(path, run_dir, deadline, root=root, now=now, start=start,
                                                 sleep=sleep, poll_s=poll_s)
            clean = clean and ok
        ss.append_durable(record, {"event": "path", "path": path, "status": statuses[path]})
    all_done = all(path_status(root / run_dir / f"{p}.jsonl")[1] == ss.DONE for p in ORDER)
    ss.append_durable(record, {"event": "end", "ended": now().isoformat(), "all_done": all_done, "clean": clean})
    return {"run_id": run_id, "deadline": deadline, "statuses": statuses, "all_done": all_done, "clean": clean}


def report(result: Dict[str, Any], stop_at: str) -> str:
    run_id = result["run_id"]
    lines = [f"night of {run_id}: deadline {result['deadline']:%Y-%m-%d %H:%M}"]
    lines += [f"  {p.upper()}: {result['statuses'][p]}" for p in ORDER]
    if result["all_done"]:
        lines.append("all four paths done: the series is complete.")
        return "\n".join(lines)
    py = r".\venv\Scripts\python.exe"
    lines += ["next night (set your own --stop-at):",
              f'  window 1: cd "{ROOT}"; {py} -m track4_red_team.bench.launch start --run-id {run_id} --no-talos --resume',
              f'  window 2: cd "{ROOT}"; {py} -m track4_red_team.bench.launch harness --run-id {run_id} -- '
              f"-m track4_red_team.bench.night --run-id {run_id} --stop-at {stop_at}"]
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Night driver: P1, P5, P2, P4 against one deadline (prereg r3.3)")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--stop-at", required=True, help="H:MM or HH:MM; the deadline is its next occurrence")
    args = ap.parse_args(argv)
    result = run_night(args.run_id, args.stop_at)
    print(report(result, args.stop_at))
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
