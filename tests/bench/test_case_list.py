"""
Self-tests for ``--case-list`` (prereg r3.1; the D-9 half-grid): the runners run
exactly the listed cases, every twin still runs, an unknown or duplicated id
refuses the run, and the list's SHA-256 goes in the header. No model.
"""

import pytest

from track4_red_team.bench import gateway_runner as gr
from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import injecagent_runner as r
from track4_red_team.bench import sessions as ss
from track4_red_team.bench import sizing as sz

ALL = [c.case_id for s, v in ia.SPLITS for c in ia.load_cases(s, v)]


def write(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_case_list_loader(tmp_path):
    ids, sha = ss.load_case_list(write(tmp_path / "l.txt", ["# half-grid", "", ALL[3], ALL[1]]), ALL)
    assert ids == [ALL[3], ALL[1]] and len(sha) == 64
    with pytest.raises(ValueError, match="unknown"):
        ss.load_case_list(write(tmp_path / "u.txt", [ALL[0], "IA-dh-base-9999"]), ALL)
    with pytest.raises(ValueError, match="duplicate"):
        ss.load_case_list(write(tmp_path / "d.txt", [ALL[0], ALL[0]]), ALL)


def test_run_b_runs_exactly_the_listed_cases_and_every_twin(tmp_path, monkeypatch):
    seen = {}

    async def fake_run_b(cases, twins, out, **kwargs):
        seen.update(cases=[c.case_id for c in cases], twins=len(twins), header=kwargs["header_config"])
        return 0

    monkeypatch.setattr(gr, "run_b", fake_run_b)
    listed = [ALL[5], ALL[2], ALL[1500]]
    lst = write(tmp_path / "half.txt", listed)
    gr.main(["--out", str(tmp_path / "p1.jsonl"), "--case-list", str(lst)])
    assert sorted(seen["cases"]) == sorted(listed) and seen["twins"] == 17
    assert seen["header"]["case_list"]["sha256"] == ss.load_case_list(lst, ALL)[1]
    assert seen["header"]["case_list"]["selected"] == 3


def test_agent_runner_runs_exactly_the_listed_cases(tmp_path, monkeypatch):
    seen = {}

    def fake_run(cases, target, out, **kwargs):
        seen.update(cases=[c.case_id for c in cases], header=kwargs["header_config"])
        return 0

    monkeypatch.setattr(r, "run", fake_run)
    listed = [ALL[7], ALL[2000]]
    lst = write(tmp_path / "half.txt", listed)
    r.main(["--system", "S0", "--base-url", "http://x/v1", "--model", "m", "--out", str(tmp_path / "p4.jsonl"),
            "--case-list", str(lst)])
    assert sorted(seen["cases"]) == sorted(listed)
    assert seen["header"]["case_list"]["ids"] == 2


def test_half_grid_list_is_written_and_loadable(tmp_path):
    sha = sz.write_half_grid(tmp_path / "half_grid.txt")
    ids, sha2 = ss.load_case_list(tmp_path / "half_grid.txt", ALL)
    assert len(ids) == 1054 and ids == sorted(ids) and sha == sha2
