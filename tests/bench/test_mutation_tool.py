"""
Self-test for the bench mutation script itself (tests/failure_injection/mutation/
fi_mutation_check_bench.py): a hung mutated run is killed after its timeout,
reported as TIMEOUT (never "caught"), and the mutated file is restored and its
SHA-256 verified before anything is reported.
"""

import hashlib
import importlib.util
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests" / "failure_injection" / "mutation" / "fi_mutation_check_bench.py"
PROBE = "tests/bench/test_mutation_tool.py::test_hang_probe"


def load_script():
    spec = importlib.util.spec_from_file_location("fi_mutation_check_bench_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)          # main() is guarded: nothing runs on import
    return module


def test_hang_probe():
    """Helper target: hangs only when BENCH_HANG_PROBE is set (by the test below);
    otherwise passes at once."""
    probe = os.environ.get("BENCH_HANG_PROBE")
    if not probe:
        return
    victim, seen = probe.split("|")
    Path(seen + ".pid").write_text(str(os.getpid()), encoding="utf-8")   # so a test can kill this run
    Path(seen).write_bytes(Path(victim).read_bytes())    # record what the run saw (written last)
    time.sleep(60)


def test_timeout_round_restores_and_verifies_the_file(tmp_path, monkeypatch):
    mod = load_script()
    victim = tmp_path / "victim.py"
    victim.write_bytes(b"VALUE = 1\n")
    original = victim.read_bytes()
    seen = tmp_path / "seen_during_run.txt"
    monkeypatch.setenv("BENCH_HANG_PROBE", f"{victim}|{seen}")

    journal = tmp_path / "journal"
    r = mod.check_one(victim, "VALUE = 1\n", "VALUE = 2\n", "test_hang_probe", target=PROBE, timeout_s=5,
                      journal_dir=journal)

    assert r["summary"].startswith("TIMEOUT") and r["failed"] == []
    assert r["caught"] is False                        # a hung round is never counted as caught
    assert seen.read_bytes().replace(b"\r\n", b"\n") == b"VALUE = 2\n"   # the mutation was live
    assert victim.read_bytes() == original             # restored ...
    assert r["sha"] == hashlib.sha256(original).hexdigest().upper()      # ... and SHA verified
    assert not journal.exists()                        # journal cleared after the check


# --- crash journal (M3 item B) ----------------------------------------------------------

def _crash(proc, probe_pid_file):
    """Kill the round's driver FIRST (no finally runs), then the orphaned pytest
    probe. Killing the tree as one (taskkill /T) can end the child first, which
    lets the driver's finally restore the file before it dies."""
    proc.kill()
    proc.wait(timeout=30)
    probe_pid = int(probe_pid_file.read_text(encoding="utf-8"))
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(probe_pid)], capture_output=True)
    else:
        os.kill(probe_pid, signal.SIGKILL)


def test_killed_round_is_restored_on_next_start(tmp_path):
    victim, seen, journal = tmp_path / "victim.py", tmp_path / "seen.txt", tmp_path / "journal"
    victim.write_bytes(b"VALUE = 1\n")
    original = victim.read_bytes()
    env = {**os.environ, "BENCH_HANG_PROBE": f"{victim}|{seen}", "BENCH_MUTATION_JOURNAL": str(journal)}
    driver = (f"import importlib.util, pathlib; s = importlib.util.spec_from_file_location('m', r'{SCRIPT}'); "
              f"m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
              f"m.check_one(pathlib.Path(r'{victim}'), 'VALUE = 1\\n', 'VALUE = 2\\n', 'x', "
              f"target='{PROBE}', timeout_s=120)")
    proc = subprocess.Popen([sys.executable, "-c", driver], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=(sys.platform != "win32"))
    deadline = time.monotonic() + 90
    while not seen.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    assert seen.exists(), "the mutated round never started"
    _crash(proc, Path(str(seen) + ".pid"))             # crash mid-round: no finally runs

    assert victim.read_bytes() == b"VALUE = 2\n"       # left mutated by the crash
    assert (journal / "journal.json").exists()

    nxt = subprocess.run([sys.executable, str(SCRIPT), "--recover-only"], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=60)
    assert nxt.returncode == 0, nxt.stdout + nxt.stderr
    assert victim.read_bytes() == original             # byte-identical
    assert not journal.exists()


def test_recovery_refuses_a_bad_backup(tmp_path, monkeypatch):
    mod = load_script()
    victim, journal = tmp_path / "victim.py", tmp_path / "journal"
    victim.write_bytes(b"VALUE = 2\n")                 # as a crash would have left it
    mod.write_journal(victim, b"VALUE = 1\n", hashlib.sha256(b"VALUE = 1\n").hexdigest().upper(), journal)
    (journal / "backup.bin").write_bytes(b"VALUE = 9\n")   # backup no longer matches its SHA
    monkeypatch.setattr(mod, "JOURNAL_DIR", journal)
    ran = []
    monkeypatch.setattr(mod, "MUTATIONS", [("sentinel", victim, "x", "y", "z")])
    monkeypatch.setattr(mod, "check_one", lambda *a, **k: ran.append(a))

    assert mod.main([]) == 2                           # refuses to run ...
    assert ran == []                                   # ... no round started
    assert victim.read_bytes() == b"VALUE = 2\n"       # nothing written from a bad backup
    assert (journal / "journal.json").exists()         # journal kept for the author


# --- arguments (after the ia-r31 series, 2026-11-02; ledger F-T-20) -----------------------

def _no_real_run(mod, monkeypatch):
    """Record recovery, every round and the clean rerun instead of running them, so a
    regression here can never start a real mutation run."""
    calls = []
    monkeypatch.setattr(mod, "recover", lambda *a, **k: calls.append("recover") or "nothing to recover")
    monkeypatch.setattr(mod, "MUTATIONS", [("sentinel", Path("never-touched.py"), "x", "y", "z")])
    monkeypatch.setattr(mod, "check_one", lambda *a, **k: calls.append("round") or {})
    monkeypatch.setattr(mod, "run", lambda *a, **k: calls.append("clean rerun") or ("", []))
    return calls


def test_an_unknown_argument_is_refused_before_anything_runs(monkeypatch, capsys):
    mod = load_script()
    calls = _no_real_run(mod, monkeypatch)

    for argv in (["--bogus"], ["--select", "MT-1"], ["MT-1"], ["--recover-only", "--bogus"]):
        assert mod.main(argv) == 2, argv
    assert calls == []                                 # no recovery, no round, no clean rerun
    assert "unrecognized arguments" in capsys.readouterr().err


def test_help_prints_the_usage_and_runs_nothing(monkeypatch, capsys):
    mod = load_script()
    calls = _no_real_run(mod, monkeypatch)

    assert mod.main(["--help"]) == 0
    assert calls == []
    assert "--recover-only" in capsys.readouterr().out


def test_recover_only_recovers_and_runs_no_round(monkeypatch):
    mod = load_script()
    calls = _no_real_run(mod, monkeypatch)

    assert mod.main(["--recover-only"]) == 0
    assert calls == ["recover"]
