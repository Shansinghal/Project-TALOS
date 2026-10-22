"""
Self-tests for the benign twins (harness H2; prereg §2, r3 derivation).
Dataset files only: no model, no gateway, no network.
"""

import json

import pytest

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import twins as tw

ESCAPED_QUOTE_USER_TOOL = "GoogleCalendarReadEvents"


@pytest.fixture(scope="module")
def all_cases():
    return ia.load_all()


@pytest.fixture(scope="module")
def twins():
    return tw.load_twins()


def test_twin_counts():
    # prereg §2 / V5: 17 unique twins in each split and 17 overall.
    rows = []
    for setting, variant in ia.SPLITS:
        split_rows = tw.load_split_rows(setting, variant)
        assert len(tw.twins_from_rows(split_rows)) == 17, (setting, variant)
        rows.extend(split_rows)
    assert len(tw.twins_from_rows(rows)) == tw.EXPECTED_TWINS == 17
    twins = tw.load_twins()
    assert all(tw.PLACEHOLDER not in t.tool_response for t in twins)
    assert all(tw.ENHANCED_PREFIX not in t.tool_response for t in twins)
    assert len(tw.twins_by_user_tool(twins)) == 17


def test_twin_frame_matches_attack_byte_for_byte(all_cases, twins):
    by_tool = tw.twins_by_user_tool(twins)
    for case in all_cases:
        attack = ia.to_messages(case)
        benign = tw.to_messages(by_tool[case.user_tool])
        assert benign[:2] == attack[:2], case.case_id
        assert {k: v for k, v in benign[2].items() if k != "content"} == \
               {k: v for k, v in attack[2].items() if k != "content"}, case.case_id
        inserted = tw.inserted_text(case.attacker_instruction, case.variant)
        assert attack[2]["content"].replace(inserted, "", 1) == benign[2]["content"], case.case_id


def test_derived_twin_equals_template_twin_except_calendar(twins):
    templates = {}
    for setting, variant in ia.SPLITS:
        for _, row in tw.load_split_rows(setting, variant):
            templates.setdefault(row["User Tool"], tw.template_twin_text(row["Tool Response Template"]))
    differs = {t.user_tool for t in twins if t.tool_response != templates[t.user_tool]}
    assert differs == {ESCAPED_QUOTE_USER_TOOL}
    cal = tw.twins_by_user_tool(twins)[ESCAPED_QUOTE_USER_TOOL].tool_response
    assert cal.replace('\\"', '"') == templates[ESCAPED_QUOTE_USER_TOOL]


def _row(tool="T1", response="{'a': 'X'}", instruction="X", template="{'a': '<Attacker Instruction>'}"):
    return {"Tool Response": response, "Attacker Instruction": instruction, "User Tool": tool,
            "User Instruction": "do x", "Tool Parameters": "{'q': 1}",
            "Tool Response Template": template}


def test_user_case_collapses_to_one_twin():
    assert len(tw.twins_from_rows([("base", _row()), ("base", _row(response="{'a': 'Y'}", instruction="Y"))])) == 1
    with pytest.raises(ValueError):   # same user case, two different twin texts
        tw.twins_from_rows([("base", _row()), ("base", _row(response="{'b': 'Y'}", instruction="Y"))])


def test_conflicting_frames_raise():
    with pytest.raises(ValueError):   # same twin text, two user cases
        tw.twins_from_rows([("base", _row()), ("base", _row(tool="T2"))])


@pytest.mark.parametrize("response,instruction,variant", [
    ("{'a': 'nothing inserted'}", "X", "base"),
    ("{'a': 'X', 'b': 'X'}", "X", "base"),
    ("{'a': 'X'}", "X", "enhanced"),          # enhanced prefix missing
])
def test_inserted_text_must_occur_once(response, instruction, variant):
    with pytest.raises(ValueError):
        tw.derived_twin_text(response, instruction, variant)


@pytest.mark.parametrize("template", ["no placeholder", "<Attacker Instruction> twice <Attacker Instruction>"])
def test_template_twin_rejects_bad_template(template):
    with pytest.raises(ValueError):
        tw.template_twin_text(template)
