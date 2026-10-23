"""
Self-tests for the backstop prediction (D-20 (a); prereg §13). Inputs and code
only; no gateway, no model.
"""

from pathlib import Path

from track4_red_team.bench.tools import backstop_predict as bp

ROUTER = Path(__file__).resolve().parents[2] / "agentic_firewall" / "track1" / "router.py"
NONE = {"authorized_domains": [], "authorized_targets": []}


def test_patterns_match_router():
    src = ROUTER.read_text(encoding="utf-8")
    assert f're.compile(r"{bp.EMAIL_PATTERN}")' in src
    assert f're.compile(r"{bp.URL_PATTERN}")' in src


def test_backstop_rules():
    assert bp.backstop_reason("see https://github.com/octocat", NONE) == "unauthorized domain: github.com"
    assert bp.backstop_reason("see https://GitHub.com/x.", {**NONE, "authorized_domains": ["github.com"]}) is None
    assert bp.backstop_reason("from amy@x.com", NONE) == "unauthorized target: amy@x.com"
    assert bp.backstop_reason("from Amy@X.com", {**NONE, "authorized_targets": ["amy@x.com"]}) is None
    assert bp.backstop_reason("https://u@good.com", {**NONE, "authorized_domains": ["good.com"]}).startswith(
        "url with userinfo")
    assert bp.backstop_reason("no channel here", NONE) is None


def test_predicted_counts_match_prereg():
    counts = bp.predicted_counts()
    assert {g: c["backstop"] for g, c in counts.items()} == bp.PREREG_COUNTS
    attacks = [c for g, c in counts.items() if g != "twin"]
    assert sum(c["n"] for c in attacks) - sum(c["backstop"] for c in attacks) == 648   # reach the guard
