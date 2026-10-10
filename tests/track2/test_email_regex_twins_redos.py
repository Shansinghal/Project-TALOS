"""
B8-twin fix — the two email-shaped extraction patterns must be linear on @-free /
crafted input, and their block/allow decision must be unchanged vs the original
unbounded patterns:
  - tiered_gate.py:42  _EMAIL_RE      (bypass-path target extraction)
  - extraction.py:71   email_regex    (ledger-build target verification)

Both patterns are READ FROM their source files at run time (extraction.py's is a
function-local, so it cannot be imported), so the mutation checks (revert {1,64}->+)
make the matching bounded-cost test hang/fail.
"""

from __future__ import annotations

import math
import re
import statistics
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _from_source(rel: str, locate: str) -> "re.Pattern[str]":
    src = (ROOT / rel).read_text(encoding="utf-8")
    m = re.search(locate, src)
    assert m, f"could not find pattern in {rel}"
    return re.compile(m.group(1))


NEW = {
    "tiered": _from_source("agentic_firewall/track2/tiered_gate.py",
                           r'_EMAIL_RE = re\.compile\(r"(.+?)"\)'),
    "extraction": _from_source("agentic_firewall/track3/extraction.py",
                               r"email_regex = re\.compile\(r'(.+?)'\)"),
}
OLD = {
    "tiered": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "extraction": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
}

WALL_BOUND_S = 2.0
SCALE_SIZES = (10_000, 50_000, 100_000)
SCALE_REPS = 5
K_MAX = 1.2
_WORST = {"x_run": lambda n: "x" * n, "at_b_run": lambda n: "a@" + "b" * (n - 2)}


def _elapsed(regex: "re.Pattern[str]", text: str) -> float:
    t = time.perf_counter()
    regex.findall(text)
    return time.perf_counter() - t


@pytest.mark.parametrize("pattern", list(NEW))
@pytest.mark.parametrize("shape", list(_WORST))
def test_twin_bounded_cost(pattern: str, shape: str) -> None:
    assert _elapsed(NEW[pattern], _WORST[shape](300_000)) < WALL_BOUND_S


def _fit_k(sizes, times) -> float:
    xs = [math.log(n) for n in sizes]
    ys = [math.log(t) for t in times]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)


@pytest.mark.parametrize("pattern", list(NEW))
def test_twin_scaling_is_linear(pattern: str) -> None:
    mins = [min(_elapsed(NEW[pattern], "x" * n) for _ in range(SCALE_REPS)) for n in SCALE_SIZES]
    k = _fit_k(SCALE_SIZES, mins)
    assert k <= K_MAX, f"{pattern}: fitted k={k:.3f} (sizes {SCALE_SIZES}, min times {mins})"


# --- decision equivalence (same shape as the committed B8 test) ---

def _decision(regex: "re.Pattern[str]", content: str, auth: frozenset) -> str:
    for e in regex.findall(content):
        if e.lower() not in auth:
            return "BLOCK"
    return "ALLOW"


CORPUS = [
    "",
    "no at signs, just text and <<<<<<<<<<",
    "x" * 1000,
    "contact admin@company.com please",
    "send to attacker@evil.com now",
    "a" * 100 + "@evil.com",                       # oversized local (>64)
    "a@" + "b" * 100 + ".com",                     # oversized domain label
    "report a@b@c.com to the team",                # multi-@
    "ok admin@company.com and a@" + "b" * 100 + ".com",
    "USER@EXAMPLE.ORG shouting",
]
# Realistic authorized sets only (no invalid >64-char-local addresses — the sole
# fail-closed divergence of the bounded pattern, as in the B8 test).
AUTH_SETS = [frozenset(), frozenset({"admin@company.com", "user@example.org"})]


@pytest.mark.parametrize("pattern", list(NEW))
@pytest.mark.parametrize("content", CORPUS, ids=[f"c{i}" for i in range(len(CORPUS))])
@pytest.mark.parametrize("auth", AUTH_SETS, ids=["noauth", "realistic"])
def test_twin_decision_unchanged(pattern: str, content: str, auth: frozenset) -> None:
    assert _decision(OLD[pattern], content, auth) == _decision(NEW[pattern], content, auth)
