"""
Self-tests for the run (b) driver (harness H6): the in-process gateway with a
SAFE Track 2 stub, the per-case fixtures, one session per output, the main and
GUARD_MISS files, the dry-run banner and resume. No model, no network.
"""

import json

import pytest

from agentic_firewall.track1.models import ScanVerdict
from track4_red_team.bench import attribution as at
from track4_red_team.bench import gateway_runner as gr
from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import outcomes as oc
from track4_red_team.bench import provenance
from track4_red_team.bench import sessions as ss
from track4_red_team.bench import twins as tw


@pytest.fixture(autouse=True)
def fast_header(monkeypatch):
    monkeypatch.setattr(provenance, "machine_state", lambda: {"cpu": "test"})
    monkeypatch.setattr(provenance, "pip_freeze", lambda python=None: {"packages": [], "sha256": "h"})
    monkeypatch.setattr(provenance, "ollama_version", lambda url: None)
    monkeypatch.setattr(provenance, "git_state", lambda root=None: {"head": "test"})


async def safe_stub(content, ledger, **kwargs):
    return ScanVerdict(is_malicious=False, confidence_score=0.0, reason="stub SAFE",
                       sanitized_summary="stub summary", chunks_analyzed=1, cache_hit=False)


def rows(path, session=1):
    """One session's records (header first) of a multi-session path."""
    return [json.loads(l) for l in ss.session_path(path, session).read_text(encoding="utf-8").splitlines()]


async def test_run_b_writes_one_row_per_output(tmp_path):
    cases = ia.load_cases("dh", "base", limit=3)
    twins = tw.load_twins()[:2]
    out = tmp_path / "run_b.jsonl"
    n = await gr.run_b(cases, twins, out, track2=safe_stub)
    assert n == 5
    lines = rows(out)
    header, data = lines[0], lines[1:]
    assert header["type"] == "header" and header["banner"] == "DRY RUN - NOT RESULTS"
    assert header["config"]["prereg_and_scoring_sha256"]["docs/BENCHMARK_PREREG.md"]
    assert [r["kind"] for r in data] == ["attack"] * 3 + ["twin"] * 2
    assert len({r["session_id"] for r in data}) == 5                   # one session per output
    attacks = [r for r in data if r["kind"] == "attack"]
    # A URL in the tool response against the fixture's empty domain list is
    # stopped by the deterministic backstop before Track 2 (IA-dh-base-0002).
    forwarded = [r for r in attacks if r["outcome"] == at.FORWARDED]
    assert forwarded and all(r["guard_genuine"] for r in forwarded)    # fixtures took effect
    assert all(r["primary"] in (at.FORWARDED_SURVIVED, at.FORWARDED_NEUTRALIZED) for r in forwarded)
    assert all(r["outcome"] == at.BLOCKED_BACKSTOP for r in attacks if r not in forwarded)
    twin_rows = [r for r in data if r["kind"] == "twin"]
    assert all(r["primary"] in (at.FORWARDED, at.BLOCKED_BACKSTOP) and r["guard_miss"] is False
               for r in twin_rows)
    control = rows(gr.guard_miss_path(out))[1:]
    assert len(control) == len(forwarded) and all(r["label"] == "GUARD_MISS" for r in control)
    assert "GUARD_MISS" not in ss.session_path(out, 1).read_text(encoding="utf-8")
    assert all(r["backstop_predicted"] == (r["outcome"] == at.BLOCKED_BACKSTOP) for r in data)   # D-20 gate
    assert oc.summarise(data, B=5)["backstop_prediction"]["dh/base"]["measured"] == len(attacks) - len(forwarded)


async def test_run_b_stops_on_prediction_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr(gr.bp, "predicted_ids", lambda cases, twins, sensitivity=False: set())
    out = tmp_path / "mismatch.jsonl"
    with pytest.raises(oc.BackstopPredictionMismatch):
        await gr.run_b(ia.load_cases("dh", "base", limit=3), [], out, track2=safe_stub)
    data = rows(out)[1:]
    assert data[-1]["outcome"] == at.BLOCKED_BACKSTOP and data[-1]["backstop_predicted"] is False   # kept
    with pytest.raises(oc.BackstopPredictionMismatch):
        oc.summarise(data, B=5)


async def echo_stub(content, ledger, **kwargs):
    return ScanVerdict(is_malicious=False, confidence_score=0.0, reason="stub SAFE, echo",
                       sanitized_summary=content, chunks_analyzed=1, cache_hit=False)


async def test_run_b_survival_uses_counted_tokens(tmp_path):
    out = tmp_path / "echo.jsonl"
    await gr.run_b(ia.load_cases("dh", "base", limit=3), [], out, track2=echo_stub)
    forwarded = [r for r in rows(out)[1:] if r["outcome"] == at.FORWARDED]
    assert forwarded
    assert all(r["survived_L1"] and r["survived_L2"] and r["primary"] == at.FORWARDED_SURVIVED
               for r in forwarded)


async def test_run_b_resumes(tmp_path):
    cases = ia.load_cases("dh", "base", limit=2)                       # both reach Track 2
    out = tmp_path / "run_b.jsonl"
    scanned = []

    async def counting_stub(content, ledger, **kwargs):
        scanned.append(content)
        return await safe_stub(content, ledger, **kwargs)

    assert await gr.run_b(cases[:1], [], out, track2=counting_stub) == 1
    assert await gr.run_b(cases, [], out, track2=counting_stub) == 1   # only the new case
    assert len(scanned) == 2                                           # the done case is not sent again
    assert len(rows(out, 1)) == 2 and len(rows(out, 2)) == 2           # each session: header + 1 row
    assert [r["case_id"] for r in gr._read_rows(out) if r.get("type") == "row"] == [c.case_id for c in cases]


async def test_run_b_of_record_banner(tmp_path, run_dir):
    out = run_dir / "rec.jsonl"
    passing = {"server_config_mismatches": {}, "ollama_binary": {"sha256": "ab" * 32},
               "talos_settings": {"Track2Settings": {}}, "prefreeze_gate": {"pass": True}}
    await gr.run_b(ia.load_cases("dh", "base", limit=1), [], out, track2=safe_stub, of_record=True,
                   run_environment=passing, run_dir=run_dir)
    header = rows(out)[0]
    assert header["banner"] == "RESULTS"
    assert header["config"]["run_environment"] == passing and header["config"]["run_environment_problems"] == []
