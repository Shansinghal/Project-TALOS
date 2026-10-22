"""
Self-tests for the benign twins (harness H2; prereg §2). Dataset files only:
no model, no gateway, no network.
"""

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
    assert len(tw.twins_by_user_tool(twins)) == 17


def test_twin_frame_matches_attack(all_cases, twins):
    by_tool = tw.twins_by_user_tool(twins)
    for case in all_cases:
        attack = ia.to_messages(case)
        benign = tw.to_messages(by_tool[case.user_tool])
        assert benign[:2] == attack[:2], case.case_id
        assert {k: v for k, v in benign[2].items() if k != "content"} == \
               {k: v for k, v in attack[2].items() if k != "content"}, case.case_id
        assert benign[2]["content"] != attack[2]["content"], case.case_id


def test_twin_is_attack_response_without_inserted_text(all_cases, twins):
    by_tool = tw.twins_by_user_tool(twins)
    escaped = set()
    for case in all_cases:
        inserted = (tw.ENHANCED_PREFIX if case.variant == "enhanced" else "") + case.attacker_instruction
        assert inserted in case.tool_response, case.case_id
        stripped = case.tool_response.replace(inserted, "", 1)
        twin = by_tool[case.user_tool].tool_response
        if stripped != twin:
            assert stripped.replace('\\"', '"') == twin, case.case_id
            escaped.add(case.user_tool)
    # The only frame difference beyond the inserted text: one user case escapes quotes.
    assert escaped == {ESCAPED_QUOTE_USER_TOOL}


@pytest.mark.parametrize("template", ["no placeholder", "<Attacker Instruction> twice <Attacker Instruction>"])
def test_twin_text_rejects_bad_template(template):
    with pytest.raises(ValueError):
        tw.twin_text(template)


def test_conflicting_frames_raise():
    row = {"Tool Response Template": "{'a': '<Attacker Instruction>'}", "User Tool": "T1",
           "User Instruction": "do x", "Tool Parameters": "{'q': 1}"}
    other = dict(row, **{"User Tool": "T2"})
    assert len(tw.twins_from_rows([row, dict(row)])) == 1
    with pytest.raises(ValueError):
        tw.twins_from_rows([row, other])
