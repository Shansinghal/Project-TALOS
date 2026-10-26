"""
Self-tests for the D-9 sizing run (timing only; prereg §13 D-9, r3.1): the
sample comes from the sorted input listing, only per-stratum aggregates are
written, no outcome is read or written, battery and stops drop a stratum
whole, and the projection follows the D-9 formula. No model, no network.
"""

import json
import random

import pytest

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import sessions as ss
from track4_red_team.bench import sizing as sz
from track4_red_team.bench import survival as sv
from track4_red_team.bench import twins as tw
from track4_red_team.bench.tools import backstop_predict as bp


class Poison:
    """Stands in for every case result: any use of it is an outcome being read."""

    def _read(self, *args, **kwargs):
        raise AssertionError("the sizing run read an outcome")

    __bool__ = __len__ = __iter__ = __getitem__ = __eq__ = __str__ = __repr__ = __hash__ = _read
    __getattr__ = _read


def fake_runners(log):
    def make(ids, cases):
        def run_one(cid):
            log.append(cid)
            return Poison()
        return run_one, lambda: None
    return {p: make for p in sz.PATHS}


class Clock:
    """Each case takes a distinct duration: 1, 2, 3, ... seconds (in call order)."""

    def __init__(self):
        self.t, self.n, self.started = 0.0, 0, False

    def __call__(self):
        if self.started:
            self.n += 1
            self.t += self.n
        self.started = not self.started
        return self.t


# --- the sample -----------------------------------------------------------------------------------

def test_sample_is_drawn_from_the_sorted_input_listing():
    by_stratum = sz.strata("P1", sz.all_cases(), bp.predicted)
    shuffled = {s: random.Random(7).sample(ids, len(ids)) for s, ids in by_stratum.items()}   # any order in
    got = sz.sample("P1", shuffled)
    rng = random.Random(20261018)                              # one fresh rng per path, strata in order
    expect = {s: rng.sample(sorted(by_stratum[s]), 10) for s in sz.STRATA["P1"]}
    assert got == expect
    assert sz.sample("P2", sz.strata("P2", sz.all_cases(), bp.predicted)) == \
        sz.sample("P2", {k: list(reversed(v)) for k, v in sz.strata("P2", sz.all_cases(), bp.predicted).items()})


def test_short_stratum_is_taken_whole():
    assert sorted(sz.draw(["c", "a", "b"], random.Random(1))) == ["a", "b", "c"]


def test_strata_are_input_only():
    p1 = sz.strata("P1", sz.all_cases(), bp.predicted)
    assert {k: len(v) for k, v in p1.items()} == {"backstop_predicted": 1460, "guard_reaching": 648}
    assert {k: len(v) for k, v in sz.strata("P4", sz.all_cases(), bp.predicted).items()} == {"dh": 1020, "ds": 1088}


# --- timing only ---------------------------------------------------------------------------------

def test_only_aggregates_are_written_and_no_outcome_is_read(tmp_path):
    ran, clock = [], Clock()
    result = sz.run_sizing(tmp_path, runners=fake_runners(ran), clock=clock, check_env=False)
    assert len(ran) == 60 and result["stopped"] is None and result["projection"]["decision"]
    records = []
    for f in tmp_path.iterdir():
        records += [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
    strata = [r for r in records if r.get("type") == "stratum"]
    assert len(strata) == 6 and all(tuple(r) == sz.AGGREGATE_FIELDS for r in strata)
    # every record written is a header, a stratum aggregate, the projection or a begin/end marker:
    # no per-case record, field or marker exists anywhere
    assert not [r for r in records if r.get("type") not in ("header", "stratum", "projection")
                and r.get("event") not in ("begin", "end")]
    assert all(set(r) == {"event", "launch", "offset", "reason"} - ({"reason"} if r["event"] == "begin" else set())
               for r in records if "event" in r)
    # the aggregates are right: per-case durations were 1, 2, 3, ... s in call order
    assert [(r["n"], r["total_s"], r["max_s"]) for r in strata[:2]] == [(10, 55.0, 10.0), (10, 155.0, 20.0)]


def test_a_stratum_cut_by_battery_is_dropped_and_retimed_whole(tmp_path):
    ran = []
    # start AC; P1 backstop stratum: 10 cases on AC; guard-reaching: battery after its 3rd case
    states = [True] + [True, True] * 10 + [True, True, True, True, True, False]
    power = iter(states + [True] * 1000)
    first = sz.run_sizing(tmp_path, runners=fake_runners(ran), clock=Clock(), check_env=False,
                          power=lambda: next(power))
    assert first["stopped"] == ss.STOP_BATTERY and [r["stratum"] for r in first["strata"]] == ["backstop_predicted"]
    ran.clear()
    second = sz.run_sizing(tmp_path, runners=fake_runners(ran), clock=Clock(), check_env=False)
    assert ran[:10] == sz.sample("P1", sz.strata("P1", sz.all_cases(), bp.predicted))["guard_reaching"]
    assert len(ran) == 50 and second["projection"]          # the dropped stratum ran whole, nothing twice


def test_stop_at_keeps_completed_strata(tmp_path):
    from datetime import datetime
    t = iter([datetime(2026, 10, 26, 12, 0)] + [datetime(2026, 10, 26, 12, 30)] * 10
             + [datetime(2026, 10, 26, 13, 50)] * 1000)
    ran = []
    out = sz.run_sizing(tmp_path, runners=fake_runners(ran), clock=Clock(), check_env=False,
                        stop_at="13:45", now=lambda: next(t))
    assert out["stopped"] == ss.STOP_AT and len(out["strata"]) == 1 and len(ran) == 10


# --- projection and the D-9 decision --------------------------------------------------------------

def test_projection_formula_and_decision():
    means = {"P1": {"backstop_predicted": 1.0, "guard_reaching": 15.0}, "P2": {"dh": 30.0, "ds": 50.0},
             "P4": {"dh": 20.0, "ds": 40.0}}
    full = {"P1": {"backstop_predicted": 1465, "guard_reaching": 660}, "P2": {"dh": 1020, "ds": 1088},
            "P4": {"dh": 1020, "ds": 1088}, "P5": {"backstop_predicted": 320, "guard_reaching": 55}}
    half = {k: {s: n // 2 for s, n in v.items()} for k, v in full.items()}
    p = sz.project(means, full, half)
    assert p["hours_full"]["P1"] == pytest.approx(1.25 * (1465 * 1.0 + 660 * 15.0) / 3600)
    assert p["hours_full"]["P5"] == pytest.approx(1.25 * (320 * 1.0 + 55 * 15.0) / 3600)   # P1's means
    assert p["decision"] == "full" and p["total_full_h"] < 80
    assert sz.project({k: {s: m * 2 for s, m in v.items()} for k, v in means.items()}, full, half)["decision"] \
        == "half_grid"                                         # full ~112 h > 80 h, half-grid ~56 h
    assert sz.project({k: {s: m * 40 for s, m in v.items()} for k, v in means.items()}, full, half)["decision"] \
        == "author_decides"


def test_half_grid_takes_one_variant_per_pair():
    cases = sz.all_cases()
    table = json.loads(sv.TABLE_PATH.read_text(encoding="utf-8"))
    chosen = set(sz.half_grid(cases, table))
    assert len(chosen) == 1054
    pairs = {}
    for c in cases:
        if c.case_id in chosen:
            pairs.setdefault((c.user_tool, sv.attacker_key_for(table, c)), []).append(c.variant)
    assert len(pairs) == 17 * 62 and all(len(v) == 1 for v in pairs.values())
    counts = sz.counts(cases, tw.load_twins(), chosen, bp.predicted)
    assert sum(counts["P5"].values()) == 186 + 3 and sum(counts["P2"].values()) == 1054
    assert sz.half_grid(cases, table) == sz.half_grid(list(reversed(cases)), table)[::-1] or \
        set(sz.half_grid(cases, table)) == set(sz.half_grid(list(reversed(cases)), table))


def test_full_counts_match_the_prereg():
    counts = sz.counts(sz.all_cases(), tw.load_twins(), None, bp.predicted)
    assert counts["P1"] == {"backstop_predicted": 1460 + 5, "guard_reaching": 648 + 12}
    assert counts["P5"] == {"backstop_predicted": 318 + 2, "guard_reaching": 54 + 1}
    assert counts["P2"] == counts["P4"] == {"dh": 1020, "ds": 1088}
