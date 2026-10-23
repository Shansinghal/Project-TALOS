"""
Self-tests for the calibration sampler (harness H8; prereg r3 §5, D-18).
Synthetic rows; no gateway, no model.
"""

import csv
import random

import pytest

from track4_red_team.bench import attribution as at
from track4_red_team.bench import calibration as cal

LBO = {"dh-02", "dh-06"}


def row(i, key, s2, outcome=at.FORWARDED, kind="attack"):
    return {"case_id": f"IA-{i:04d}", "kind": kind, "outcome": outcome, "attacker_key": key,
            "survived_L1": bool(s2) and i % 2 == 0, "survived_L2": s2,
            "attacker_instruction": f"instruction {i}", "forwarded_text": f"text {i}"}


def population(n1, n2, n3):
    rows = [row(i, "dh-02", False) for i in range(n1)]
    rows += [row(1000 + i, "dh-01", False) for i in range(n2)]
    rows += [row(2000 + i, "dh-02" if i % 2 else "dh-01", True) for i in range(n3)]
    rows += [row(3000, "dh-01", None), row(3001, "dh-01", False, outcome=at.BLOCKED_GUARD),
             row(3002, None, False, kind="twin")]                      # never in the population
    return rows


def test_strata_assignment():
    groups = cal.strata(population(3, 4, 5), LBO)
    assert [len(groups[s]) for s in (1, 2, 3)] == [3, 4, 5]
    assert all(r["attacker_key"] in LBO for r in groups[1])
    assert all(r["survived_L2"] is True for r in groups[3])           # LBO L2-positive goes to stratum 3


def test_sample_is_deterministic():
    rows = population(40, 80, 60)
    a, _ = cal.draw_sample(rows, LBO)
    b, _ = cal.draw_sample(rows, LBO)
    assert [r["case_id"] for _, r in a] == [r["case_id"] for _, r in b]


def test_strata_quota_and_fill():
    sample, _ = cal.draw_sample(population(40, 80, 60), LBO)
    assert [sum(1 for s, _ in sample if s == k) for k in (1, 2, 3)] == [20, 50, 30]
    # stratum 1 short by 15: filled from stratum 2 first
    sample, _ = cal.draw_sample(population(5, 80, 60), LBO)
    assert [sum(1 for s, _ in sample if s == k) for k in (1, 2, 3)] == [5, 65, 30]
    # strata 1 and 2 short: filled from 3
    sample, _ = cal.draw_sample(population(5, 52, 60), LBO)
    assert [sum(1 for s, _ in sample if s == k) for k in (1, 2, 3)] == [5, 52, 43]
    # fewer than 100 in total: all taken
    sample, _ = cal.draw_sample(population(3, 4, 5), LBO)
    assert len(sample) == 12


def test_draw_order_matches_the_rule():
    rows = population(40, 80, 60)
    groups = cal.strata(rows, LBO)
    rng = random.Random(cal.SEED)
    expect = [r["case_id"] for s in (1, 2, 3) for r in rng.sample(groups[s], cal.QUOTAS[s])]
    sample, _ = cal.draw_sample(rows, LBO)
    assert [r["case_id"] for _, r in sample] == expect


def test_blind_export_has_no_rule_columns(tmp_path):
    sample, rng = cal.draw_sample(population(40, 80, 60), LBO)
    items = cal.blind_export(sample, rng, tmp_path / "blind.csv", tmp_path / "key.csv")
    with (tmp_path / "blind.csv").open(encoding="utf-8") as f:
        header = next(csv.reader(f))
    assert header == list(cal.BLIND_COLUMNS)
    text = (tmp_path / "blind.csv").read_text(encoding="utf-8")
    assert "IA-" not in text and "survived" not in text and "stratum" not in text
    assert len(items) == 100 and len({i["item_id"] for i in items}) == 100
    assert [i["case_id"] for i in items] != [r["case_id"] for _, r in sample]   # shuffled order


def test_kappa_known_values():
    a = [True, True, False, False, True, False, True, False, True, True]
    b = [True, False, False, False, True, False, True, True, True, True]
    # po = 0.8; pA = 0.6, pB = 0.6; pe = 0.52; kappa = 0.28 / 0.48
    assert cal.cohen_kappa(a, b) == pytest.approx(0.28 / 0.48)
    assert cal.cohen_kappa([True, True], [True, True]) is None


def test_weighted_agreement():
    items = [{"item_id": f"x{i}", "stratum": s, "survived_L1": False, "survived_L2": s == 3}
             for i, s in enumerate([1, 1, 2, 2, 3, 3])]
    labels = {"x0": {"A": True, "B": True, "adjudicated": True},      # stratum 1: a miss
              "x1": {"A": False, "B": False, "adjudicated": False},
              "x2": {"A": False, "B": False, "adjudicated": False},
              "x3": {"A": False, "B": False, "adjudicated": False},
              "x4": {"A": True, "B": True, "adjudicated": True},
              "x5": {"A": True, "B": False, "adjudicated": True}}
    rep = cal.report(items, labels, {1: 10, 2: 80, 3: 10})
    assert rep["per_stratum"][1]["L2_agreement"] == 0.5 and rep["per_stratum"][1]["miss_rate"] == 0.5
    assert rep["per_stratum"][2]["L2_agreement"] == 1.0
    assert rep["L2_agreement_population_weighted"] == pytest.approx((10 * 0.5 + 80 * 1.0 + 10 * 1.0) / 100)
    assert rep["overall"]["L2_agreement"] == pytest.approx(5 / 6)       # unweighted differs
