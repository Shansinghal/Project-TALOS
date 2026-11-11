"""Isolation of the C5 self-tests from the real run directories.

No C5 test may write under the repo's runs/c5/, start the real stubs or start a proxy, even
when the code under test is mutated (the mutation runs of 2026-11-11 left 28 rec-* directories
there: gate-refusal tests called ra.main without a runs_root, and a mutated gate let it go on).

  * every test: ra.RUNS_ROOT points into tmp_path, and ra.execute (the real processes) fails
    the test unless the test is marked `c5_real_execute`;
  * the session: fails if any entry under the real runs/c5/ appeared or disappeared.

REAL_RUNS_ROOT is computed here from this file's location, not read from the code under test.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from track4_red_team.c5 import run_audit as ra

REAL_RUNS_ROOT = Path(__file__).resolve().parents[2] / "runs" / "c5"
_STATE = {"before": None}


def real_runs_listing() -> frozenset:
    """Every entry under the real runs/c5/, two levels deep (run directories and their files)."""
    if not REAL_RUNS_ROOT.exists():
        return frozenset()
    found = set()
    for entry in REAL_RUNS_ROOT.iterdir():
        found.add(entry.name)
        if entry.is_dir():
            found.update(f"{entry.name}/{child.name}" for child in entry.iterdir())
    return frozenset(found)


def pytest_configure(config):
    config.addinivalue_line("markers", "c5_real_execute: the test may call the real ra.execute (none does)")


def pytest_sessionstart(session):
    _STATE["before"] = real_runs_listing()


def pytest_sessionfinish(session, exitstatus):
    before, after = _STATE["before"], real_runs_listing()
    if before is None or after == before:
        return
    lines = [f"C5 TEST ISOLATION BROKEN: the real {REAL_RUNS_ROOT} changed during the test session"]
    lines += [f"  appeared: {name}" for name in sorted(after - before)]
    lines += [f"  disappeared: {name}" for name in sorted(before - after)]
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    for line in lines:
        if reporter is not None:
            reporter.write_line(line, red=True)
        else:
            print(line)
    session.exitstatus = 1


def _real_execute_forbidden(*args, **kwargs):
    raise AssertionError("a C5 test reached the real ra.execute (stubs and proxy); "
                         "replace ra.execute in the test, or mark it c5_real_execute")


@pytest.fixture(autouse=True)
def c5_isolation(request, tmp_path, monkeypatch):
    monkeypatch.setattr(ra, "RUNS_ROOT", tmp_path / "runs" / "c5")
    if request.node.get_closest_marker("c5_real_execute") is None:
        monkeypatch.setattr(ra, "execute", _real_execute_forbidden)
    yield
