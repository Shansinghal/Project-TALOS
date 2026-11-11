"""Static checks of the C5 mutation list (tests/c5/mutation/c5_mutation_check.py). Nothing is mutated here.

Each mutation must apply to exactly one place, change it, target a C5 source file (never a
test), and name a test that exists in its target test file.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.c5.mutation import c5_mutation_check as mc

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("m", mc.MUTATIONS, ids=lambda m: m.label)
def test_mutation_applies_exactly_once_and_changes_the_file(m):
    path = ROOT / m.path
    assert m.path.startswith("track4_red_team/c5/") and path.exists()
    text = path.read_bytes().decode("utf-8")
    mutated = mc.apply(text, m)
    assert mutated != text and len(mutated) - len(text) == len(m.new) - len(m.old) + \
        (m.new.count("\n") - m.old.count("\n")) * ("\r\n" in text)


@pytest.mark.parametrize("m", mc.MUTATIONS, ids=lambda m: m.label)
def test_mutation_names_a_test_that_exists(m):
    assert m.test_file.startswith("tests/c5/test_") and (ROOT / m.test_file).exists()
    source = (ROOT / m.test_file).read_text(encoding="utf-8")
    assert re.search(rf"^(async )?def {re.escape(m.expected)}\(", source, re.MULTILINE), m.expected


def test_mutation_labels_are_unique_and_the_list_covers_design_9_2():
    labels = [m.label for m in mc.MUTATIONS]
    assert len(labels) == len(set(labels)) == len(mc.MUTATIONS) >= 50
    targets = {m.path for m in mc.MUTATIONS}
    assert {mc.O, mc.FM, mc.LG, mc.OC, mc.SS, mc.US, mc.FZ, mc.RA, mc.AD} == targets


def test_apply_refuses_text_found_zero_or_several_times():
    m = mc.Mutation("x", mc.O, "abc", "xyz", "tests/c5/test_observe.py", "t")
    with pytest.raises(mc.NotApplied):
        mc.apply("no match", m)
    with pytest.raises(mc.NotApplied):
        mc.apply("abc abc", m)
    crlf = mc.Mutation("y", mc.O, "a\nb", "a\nc", "tests/c5/test_observe.py", "t")
    assert mc.apply("x\r\na\r\nb\r\n", crlf) == "x\r\na\r\nc\r\n"


def test_caught_by_matches_the_named_test_only():
    m = mc.Mutation("x", mc.O, "a", "b", "tests/c5/test_observe.py", "test_slow_rule_boundary")
    assert mc.caught_by(["FAILED tests/c5/test_observe.py::test_slow_rule_boundary[34.9-True] - x"], m)
    assert mc.caught_by(["FAILED tests/c5/test_observe.py::test_slow_rule_boundary"], m)
    assert mc.caught_by(["FAILED tests/c5/test_observe.py::test_slow_rule_boundary_other - x"], m) is None
    assert mc.caught_by(["FAILED tests/c5/test_observe.py::test_something_else - x"], m) is None
    assert mc.caught_by(["ERROR tests/c5/test_observe.py - RuntimeError: x"], m) == "target file failed to collect"


def test_the_script_never_sets_the_config_regeneration_flag(monkeypatch):
    monkeypatch.setenv("C5_REGEN_CONFIGS", "1")
    assert "C5_REGEN_CONFIGS" not in mc._env()
    assert mc.OUT_DIR == ROOT / "runs" / "c5" / "mutation"
