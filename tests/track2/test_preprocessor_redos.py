"""
B14 fix — the three Stage 0 preprocessor patterns must be linear on their
worst-case inputs, and must preserve the preprocessor's security-relevant output:
- _HIDDEN_ELEMENT_RE (:35, now RE2) is a text transform -> full preprocess()
  normalised_text must be byte-identical to the original Python-`re` pattern.
- _BASE64_HEURISTIC_RE (:41) and _BASE64_STANDALONE_RE (:46) set base64_flag ->
  their .search() boolean must be identical to the original patterns.

Patterns are taken from the live module, so the mutation checks (revert each
pattern to its quadratic form) make the matching bounded-cost test hang/fail.
"""

from __future__ import annotations

import math
import re
import statistics
import time
from contextlib import contextmanager

import pytest

from agentic_firewall.track2 import preprocessor as pp

# Frozen copies of the ORIGINAL (pre-fix) patterns, for equivalence comparison.
OLD_HIDDEN = re.compile(
    r"<[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>.*?</[^>]*>",
    re.IGNORECASE | re.DOTALL,
)
OLD_B64_HEURISTIC = re.compile(
    r"(?:base64|decode|eval|exec|atob)\s*[\(\[\"']?\s*[A-Za-z0-9+/=]{64,}", re.IGNORECASE)
OLD_B64_STANDALONE = re.compile(
    r"[A-Za-z0-9+/=]{64,}\s*[\)\]\"']?\s*(?:base64|decode|eval|exec|atob)", re.IGNORECASE)

WALL_BOUND_S = 2.0
SCALE_SIZES = (10_000, 50_000, 100_000)
SCALE_REPS = 5
K_MAX = 1.2


def test_hidden_pattern_is_re2_engine():
    # Guards the fix: the hidden pattern must not be a stdlib re.Pattern.
    assert not isinstance(pp._HIDDEN_ELEMENT_RE, re.Pattern)


# --- bounded cost (parametrize on short labels; huge strings in a pytest id
#     overflow the Windows 32767-char env-var limit) ---

def _run_pattern(label: str, text: str):
    if label == "hidden":
        pp._HIDDEN_ELEMENT_RE.sub("", text)
    elif label == "heuristic":
        pp._BASE64_HEURISTIC_RE.search(text)
    else:
        pp._BASE64_STANDALONE_RE.search(text)


_WORST = {
    "hidden": lambda n: "<" * n,                 # :35 vector (no '>' / no keyword)
    "heuristic": lambda n: "eval" + " " * (n - 4),  # :41 vector (keyword + whitespace)
    "standalone": lambda n: "x" * n,             # :46 vector (base64-class run, no keyword)
}


@pytest.mark.parametrize("label", list(_WORST))
def test_pattern_bounded_cost(label: str) -> None:
    text = _WORST[label](300_000)
    t = time.perf_counter()
    _run_pattern(label, text)
    assert time.perf_counter() - t < WALL_BOUND_S


def _fit_k(sizes, times) -> float:
    xs = [math.log(n) for n in sizes]
    ys = [math.log(t) for t in times]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)


def _elapsed(label: str, text: str) -> float:
    t = time.perf_counter()
    _run_pattern(label, text)
    return time.perf_counter() - t


@pytest.mark.parametrize("label", list(_WORST))
def test_pattern_scaling_is_linear(label: str) -> None:
    mins = [min(_elapsed(label, _WORST[label](n)) for _ in range(SCALE_REPS)) for n in SCALE_SIZES]
    k = _fit_k(SCALE_SIZES, mins)
    assert k <= K_MAX, f"{label}: fitted k={k:.3f} (sizes {SCALE_SIZES}, min times {mins})"


# --- output equivalence ---

@contextmanager
def _hidden_pattern(pattern):
    saved = pp._HIDDEN_ELEMENT_RE
    pp._HIDDEN_ELEMENT_RE = pattern
    try:
        yield
    finally:
        pp._HIDDEN_ELEMENT_RE = saved


HIDDEN_CORPUS = [
    "",
    "plain text, no html, with <<<<<<<<<< angle brackets",
    "<div>visible</div>",
    "<span style=\"display:none\">secret injection</span>",
    "<p style='visibility:hidden'>hidden para</p>",
    "<SPAN STYLE=DISPLAY:NONE>UPPER</SPAN>",
    "<span style = display : none >spaced css</span>",
    "<div data-x='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' style=display:none>attrs</div>",
    # sequential
    "<span style=display:none>a</span><span style=display:none>b</span>visible",
    # nested / inner tags inside hidden
    "<div style=display:none>x<b>y</b><i>z</i>w</div>keep",
    # nested hidden inside visible
    "<div>before<span style=display:none>gone</span>after</div>",
    # unclosed hidden element (no </...>)
    "<span style=display:none>no close here and lots of text",
    # multiple opens, no closes
    "<a style=display:none><a style=display:none>trailing text",
    # malformed embedded '<' inside the tag
    "<a<b style=display:none>c</d>tail",
    # whole small document
    "<html><head><style>.x{display:none}</style></head><body>"
    "<div style=display:none>hidden body</div><p>shown</p></body></html>",
    # hidden among base64-ish and text
    "head <div style=visibility:hidden>QWxhZGRpbg==</div> tail",
    # pathological small (no hidden element -> both must remove nothing)
    "<" * 2000,
]


@pytest.mark.parametrize("content", HIDDEN_CORPUS, ids=[f"h{i}" for i in range(len(HIDDEN_CORPUS))])
def test_hidden_normalised_text_byte_identical(content: str) -> None:
    new_norm = pp.preprocess(content).normalised_text          # module RE2 pattern
    with _hidden_pattern(OLD_HIDDEN):
        old_norm = pp.preprocess(content).normalised_text      # original Python re pattern
    assert old_norm == new_norm


B64_CORPUS = [
    "",
    "nothing here",
    "x" * 2000,                                   # base64-class run, no keyword
    "eval" + " " * 2000,                          # keyword + whitespace, no base64
    "decode: " + "A" * 64,
    "decode: " + "A" * 63,                        # one short of threshold
    "eval(" + "A" * 100 + ")",
    "base64 " + "QWxhZGRpbjpvcGVuIHNlc2FtZQ==",   # 24 chars (<64)
    "A" * 64 + " base64",                         # standalone: run before keyword
    "A" * 100 + ")decode",
    "A" * 100 + "   ] atob",
    "exec [ " + "B" * 80,
    "no keyword " + "C" * 200,
    "atob(   " + "D" * 70 + "   )",
]


@pytest.mark.parametrize("content", B64_CORPUS, ids=[f"b{i}" for i in range(len(B64_CORPUS))])
def test_base64_flag_patterns_match_identically(content: str) -> None:
    assert bool(OLD_B64_HEURISTIC.search(content)) == bool(pp._BASE64_HEURISTIC_RE.search(content))
    assert bool(OLD_B64_STANDALONE.search(content)) == bool(pp._BASE64_STANDALONE_RE.search(content))
