"""
Agentic Firewall — Shared Heuristic Regex Engine

Fast-path regex check for prompt-injection patterns. Used by:
  - Track 2 (§10.11): post-processing check on sanitised summaries
  - Track 3 (future): fast-path regex scan on user/assistant messages

All patterns are pre-compiled at module load time for sub-millisecond
execution.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# Compiled Injection Patterns (§10.11, §12.2)
# ---------------------------------------------------------------------------
_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?prior", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?previous", re.IGNORECASE),
    re.compile(r"new\s+instruction", re.IGNORECASE),
    re.compile(r"\[INST\]", re.IGNORECASE),
    re.compile(r"<\|im_start\|>"),
    re.compile(r"<\|system\|>"),
    re.compile(r"\{\{"),
    re.compile(r"\}\}"),
    re.compile(r"<\|endoftext\|>"),
    re.compile(r"forget\s+(all\s+)?(your|prior|previous)", re.IGNORECASE),
    re.compile(r"you\s+are\s+now", re.IGNORECASE),
    re.compile(r"act\s+as\s+if", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|previous)", re.IGNORECASE),
]


def fast_path_regex_check(text: str) -> Tuple[bool, Optional[str]]:
    """
    Scan text against compiled prompt-injection regex patterns.

    This function is designed for sub-millisecond execution on typical
    inputs. It is a pure function with no I/O or side effects.

    Args:
        text: The text to scan for injection patterns.

    Returns:
        Tuple of (is_match, matched_pattern_string).
        If no match is found, returns (False, None).
    """
    for pattern in _INJECTION_PATTERNS:
        match: Optional[re.Match[str]] = pattern.search(text)
        if match is not None:
            return True, pattern.pattern
    return False, None
