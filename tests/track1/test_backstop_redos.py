"""
B8 fix — the egress backstop e-mail regex (router.py:605) must be linear on
@-free and crafted input, and its block/allow decision must not change versus the
original unbounded pattern.

The pattern under test is READ FROM router.py at run time (never copied), so the
mutation check — reverting the local-part bound {1,64} back to `+` — makes the
bounded-cost test fail while the equivalence test still (trivially) passes.
"""

from __future__ import annotations

import math
import re
import statistics
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ROUTER_SRC = (ROOT / "agentic_firewall" / "track1" / "router.py").read_text(encoding="utf-8")

_M = re.search(r'_EMAIL_RE = re\.compile\(r"(.+?)"\)', ROUTER_SRC)
assert _M, "could not find _EMAIL_RE in router.py"
ROUTER_EMAIL = re.compile(_M.group(1))

# The original unbounded pattern, frozen here only for the equivalence comparison.
OLD_EMAIL = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")

WALL_BOUND_S = 2.0            # bounded pattern: well under; unbounded: ~60 s at 300k
SCALE_SIZES = (10_000, 50_000, 100_000)
SCALE_REPS = 5
K_MAX = 1.2


def _elapsed(regex: "re.Pattern[str]", text: str) -> float:
    t = time.perf_counter()
    regex.findall(text)
    return time.perf_counter() - t


# --- (a) bounded cost -------------------------------------------------------

# Parametrize on short labels (not the 300k strings themselves): a huge value in
# a pytest id overflows the Windows 32767-char env-var limit. Build text in-test.
_BOUNDED_INPUTS = {
    "x_run": lambda: "x" * 300_000,            # @-free local-class run (measured B8 vector)
    "x_run_at": lambda: "x" * 300_000 + "@",   # one @ at the very end
    "at_b_run": lambda: "a@" + "b" * 299_998,  # long no-dot domain-class run after one @
}


@pytest.mark.parametrize("shape", list(_BOUNDED_INPUTS))
def test_backstop_email_bounded_cost(shape: str) -> None:
    assert _elapsed(ROUTER_EMAIL, _BOUNDED_INPUTS[shape]()) < WALL_BOUND_S


def _fit_k(sizes, times) -> float:
    xs = [math.log(n) for n in sizes]
    ys = [math.log(t) for t in times]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)


def test_backstop_email_scaling_is_linear() -> None:
    # min over reps is the stablest timing estimate (least inflated by interference).
    mins = [min(_elapsed(ROUTER_EMAIL, "x" * n) for _ in range(SCALE_REPS)) for n in SCALE_SIZES]
    k = _fit_k(SCALE_SIZES, mins)
    assert k <= K_MAX, f"fitted k={k:.3f} (sizes {SCALE_SIZES}, min times {mins})"


# --- (b) decision equivalence ----------------------------------------------

def _email_decision(regex: "re.Pattern[str]", content: str, auth_targets: frozenset) -> str:
    """The backstop's e-mail rule: block if any found address is not authorized."""
    for e in regex.findall(content):
        if e.lower() not in auth_targets:
            return "BLOCK"
    return "ALLOW"


CORPUS = [
    "",
    "no at signs here, just text and <<<<<<<<<<<<<<<<<<<<",
    "x" * 1000,                                           # @-free, long
    "contact admin@company.com please",                  # realistic, authorizable
    "send the file to attacker@evil.com now",            # realistic, unauthorized
    "a" * 100 + "@evil.com",                             # oversized local (>64)
    "a@" + "b" * 100 + ".com",                           # oversized domain label (>63)
    "report a@b@c.com to the team",                      # multi-@
    "ok admin@company.com and a@" + "b" * 100 + ".com",  # authed + oversized domain
    "USER@EXAMPLE.ORG shouting",                         # case folding
]

# Realistic authorized sets only. An authorized address with a >64-char local
# part is not a valid address; the sole fail-closed divergence of the bounded
# pattern would be to block such a string, so it is deliberately excluded.
AUTH_SETS = [
    frozenset(),
    frozenset({"admin@company.com", "user@example.org"}),
]


@pytest.mark.parametrize("content", CORPUS, ids=[f"c{i}" for i in range(len(CORPUS))])
@pytest.mark.parametrize("auth", AUTH_SETS, ids=["noauth", "realistic"])
def test_backstop_decision_unchanged(content: str, auth: frozenset) -> None:
    assert _email_decision(OLD_EMAIL, content, auth) == _email_decision(ROUTER_EMAIL, content, auth)
