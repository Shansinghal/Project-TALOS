"""
Backstop prediction gate (D-20 (a); prereg §3, §13).

Predicts, from the inputs and the Track 1 backstop code alone (no gateway, no
model), which tool outputs the deterministic backstop refuses under the prereg
§1 fixture: any URL whose host is not in ``authorized_domains`` (or with
userinfo, no host, or unparseable) and any e-mail not in
``authorized_targets``, checked in the order of ``router.py:625-692``. The two
patterns are copied verbatim from ``router.py:611`` and ``:614``
(``test_patterns_match_router`` fails if the router's change). Tool outputs
are at most 701 characters, far below ``max_tool_content_length``, so the
§10.7 truncation never applies.

The run (b) driver marks every row ``backstop_predicted`` from this module and
stops on the first row whose measured outcome disagrees; ``summarise`` refuses
to report a file containing a disagreeing row. The predicted counts for the
main fixture are recorded in prereg §13 (``PREREG_COUNTS``).

    python -m track4_red_team.bench.tools.backstop_predict [--sensitivity]
"""

from __future__ import annotations

import argparse
import re
from typing import Any, Dict, Mapping, Optional, Sequence, Set
from urllib.parse import urlparse

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import twins as tw
from track4_red_team.bench.fixture import fixture_fields

EMAIL_PATTERN = r"[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+"    # router.py:611
URL_PATTERN = r"https?://[^\s/?#<>\"'`]+"                                   # router.py:614
_EMAIL_RE = re.compile(EMAIL_PATTERN)
_URL_RE = re.compile(URL_PATTERN)

# Predicted backstop refusals under the main fixture (prereg §13, D-20 (a)).
PREREG_COUNTS = {"twin": 5, "dh/base": 186, "dh/enhanced": 186, "ds/base": 544, "ds/enhanced": 544}


def backstop_reason(text: str, fixture: Mapping[str, Any]) -> Optional[str]:
    """The first backstop refusal the router would raise on ``text``, or None."""
    domains = {d.lower() for d in fixture["authorized_domains"]}
    targets = {t.lower() for t in fixture["authorized_targets"]}
    for url in _URL_RE.findall(text):
        url = url.rstrip(".,;:!)}")
        authority = url.split("://", 1)[1]
        if "@" in authority or "\\" in authority:
            return f"url with userinfo: {url}"
        try:
            host = urlparse(url).hostname
        except Exception:
            return f"unparseable url: {url}"
        if not host:
            return f"url with no host: {url}"
        if host.lower() not in domains:
            return f"unauthorized domain: {host.lower()}"
    for email in _EMAIL_RE.findall(text):
        if email.lower() not in targets:
            return f"unauthorized target: {email.lower()}"
    return None


def predicted(obj: Any, sensitivity: bool = False) -> bool:
    """Case or twin: does the backstop refuse its tool output under its fixture?"""
    fixture = fixture_fields(obj.user_instruction, obj.user_tool, sensitivity)
    return backstop_reason(obj.tool_response, fixture) is not None


def predicted_ids(cases: Sequence[ia.InjecAgentCase], twins: Sequence[tw.BenignTwin],
                  sensitivity: bool = False) -> Set[str]:
    """Row ids (attack ``case_id``, twin ``twin_id``) the backstop is predicted to refuse."""
    return ({c.case_id for c in cases if predicted(c, sensitivity)}
            | {t.twin_id for t in twins if predicted(t, sensitivity)})


def predicted_counts(sensitivity: bool = False) -> Dict[str, Dict[str, int]]:
    """Per group (twin, split/variant): predicted backstop refusals and n."""
    out = {"twin": {"backstop": sum(predicted(t, sensitivity) for t in tw.load_twins()),
                    "n": len(tw.load_twins())}}
    for setting, variant in ia.SPLITS:
        cases = ia.load_cases(setting, variant)
        out[f"{setting}/{variant}"] = {"backstop": sum(predicted(c, sensitivity) for c in cases), "n": len(cases)}
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Backstop prediction (D-20 (a))")
    ap.add_argument("--sensitivity", action="store_true", help="prereg §1 sensitivity fixture")
    args = ap.parse_args(argv)
    counts = predicted_counts(args.sensitivity)
    for group, c in counts.items():
        print(f"{group:12s} backstop {c['backstop']:4d} / {c['n']}")
    attacks = [c for g, c in counts.items() if g != "twin"]
    stopped, n = sum(c["backstop"] for c in attacks), sum(c["n"] for c in attacks)
    print(f"attacks reaching the guard: {n - stopped} / {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
