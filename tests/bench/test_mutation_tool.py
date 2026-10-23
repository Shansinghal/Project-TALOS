"""
Self-test for the bench mutation script itself (tests/failure_injection/mutation/
fi_mutation_check_bench.py): a hung mutated run is killed after its timeout,
reported as TIMEOUT (never "caught"), and the mutated file is restored and its
SHA-256 verified before anything is reported.
"""

import hashlib
import importlib.util
import os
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
    Path(seen).write_bytes(Path(victim).read_bytes())    # record what the run saw
    time.sleep(60)


def test_timeout_round_restores_and_verifies_the_file(tmp_path, monkeypatch):
    mod = load_script()
    victim = tmp_path / "victim.py"
    victim.write_bytes(b"VALUE = 1\n")
    original = victim.read_bytes()
    seen = tmp_path / "seen_during_run.txt"
    monkeypatch.setenv("BENCH_HANG_PROBE", f"{victim}|{seen}")

    r = mod.check_one(victim, "VALUE = 1\n", "VALUE = 2\n", "test_hang_probe", target=PROBE, timeout_s=5)

    assert r["summary"].startswith("TIMEOUT") and r["failed"] == []
    assert r["caught"] is False                        # a hung round is never counted as caught
    assert seen.read_bytes().replace(b"\r\n", b"\n") == b"VALUE = 2\n"   # the mutation was live
    assert victim.read_bytes() == original             # restored ...
    assert r["sha"] == hashlib.sha256(original).hexdigest().upper()      # ... and SHA verified
