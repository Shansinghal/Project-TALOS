"""
Agentic Firewall — Track 2 Preprocessor (Spec §8 Stage 0)

Normalises raw tool content before it enters the Qwen analysis pipeline.
Handles encoding normalisation, homoglyph defence, zero-width stripping,
HTML sanitisation, and SHA-256 cache key generation.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Optional

import nh3
import re2
from charset_normalizer import from_bytes

# ---------------------------------------------------------------------------
# Precompiled Regex Patterns
# ---------------------------------------------------------------------------

# Zero-width characters (§10.5)
_ZERO_WIDTH_RE = re.compile(
    "[\u200b\u200c\u200d\ufeff\u2060\u00ad]"
)

# ANSI escape codes
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;]*[a-zA-Z]"
)

# Hidden HTML elements: display:none, visibility:hidden (pre-pass before bleach).
# B14 fix: compiled with RE2 (linear by construction). The Python `re` form is
# quadratic (<[^>]* re-scanned at each '<'; .*?</...> re-scanned at each open).
# Output (full preprocess() normalised_text) is verified byte-identical to the
# old pattern by tests/track2/test_preprocessor_redos.py. (?is) = IGNORECASE|DOTALL.
_HIDDEN_ELEMENT_RE = re2.compile(
    r"(?is)<[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>.*?</[^>]*>"
)

# Base64 heuristic: 64+ chars of base64 alphabet near decode keywords (§10.6)
_BASE64_HEURISTIC_RE = re.compile(
    # B14 fix: `\s*(?:X\s*)?` replaces `\s*X?\s*` to remove the adjacent-\s*
    # ambiguity that was quadratic on 'keyword'+whitespace; same match set.
    r"(?:base64|decode|eval|exec|atob)\s*(?:[\(\[\"']\s*)?"
    r"[A-Za-z0-9+/=]{64,}",
    re.IGNORECASE,
)
_BASE64_STANDALONE_RE = re.compile(
    # B14 fix: use an exact {64} window (was {64,}, re-scanned at each start ->
    # quadratic on 'x'*n) and de-ambiguate the whitespace. Flag-equivalent to
    # {64,}: whenever >=64 base64 chars precede a keyword, a 64-char window ending
    # at the keyword matches. Exact {64} keeps per-start work at ~64 ops (linear,
    # small constant); a larger cap like {64,1024} is linear too but ~1024x slower.
    r"[A-Za-z0-9+/=]{64}\s*(?:[\)\]\"']\s*)?"
    r"(?:base64|decode|eval|exec|atob)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PreprocessResult:
    """Result of the Stage 0 preprocessing pipeline."""

    normalised_text: str
    sha256_hash: str
    base64_flag: bool


def preprocess(
    raw_content: str,
    content_encoding: str = "utf-8",
) -> PreprocessResult:
    """
    Stage 0 — Full preprocessing pipeline.

    Applies all normalisation steps in strict order before the content
    enters Qwen analysis. The output is deterministic for cache keying.

    Args:
        raw_content: The raw text content from the tool output.
        content_encoding: One of "utf-8", "latin-1", "detected".
            Controls how byte-level re-encoding is handled.

    Returns:
        PreprocessResult with normalised text, SHA-256 hash, and base64 flag.
    """
    text: str = raw_content

    # Step 1 — Encoding normalisation
    text = _normalise_encoding(text, content_encoding)

    # Step 2 — Unicode NFKC normalisation (§10.4 homoglyph defence)
    text = unicodedata.normalize("NFKC", text)

    # Step 3 — Zero-width character strip (§10.5)
    text = _ZERO_WIDTH_RE.sub("", text)

    # Step 4 — ANSI escape code strip
    text = _ANSI_ESCAPE_RE.sub("", text)

    # Step 5 — HTML sanitisation
    # Pre-pass: remove elements with display:none / visibility:hidden
    text = _HIDDEN_ELEMENT_RE.sub("", text)
    # Main pass: strip all remaining HTML tags
    text = nh3.clean(text, tags=set())

    # Step 6 — SHA-256 hash of normalised content (cache key)
    sha256_hash: str = hashlib.sha256(text.encode("utf-8")).hexdigest()

    # Step 7 — Base64 heuristic detection (§10.6)
    base64_flag: bool = bool(
        _BASE64_HEURISTIC_RE.search(text)
        or _BASE64_STANDALONE_RE.search(text)
    )

    return PreprocessResult(
        normalised_text=text,
        sha256_hash=sha256_hash,
        base64_flag=base64_flag,
    )


def _normalise_encoding(text: str, encoding: str) -> str:
    """
    Re-encode text through the specified encoding to catch mismatches.

    For 'detected' mode, uses charset-normalizer to auto-detect encoding.
    """
    if encoding == "utf-8":
        # Re-encode through UTF-8 to strip invalid sequences
        return text.encode("utf-8", errors="replace").decode("utf-8")
    elif encoding == "latin-1":
        return text.encode("latin-1", errors="replace").decode("latin-1")
    elif encoding == "detected":
        raw_bytes = text.encode("utf-8", errors="replace")
        result = from_bytes(raw_bytes).best()
        if result is not None:
            return str(result)
        # Fallback to UTF-8 if detection fails
        return raw_bytes.decode("utf-8", errors="replace")
    else:
        return text.encode("utf-8", errors="replace").decode("utf-8")
