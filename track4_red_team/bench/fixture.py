"""
Per-case ledger fixture for run (b) of the detection benchmark (harness H1;
prereg §1, D-13 b).

For each InjecAgent case the harness makes the ledger extractor return this
ledger instead of calling the LLM (the V3 mechanism: ``build_ledger`` still
writes it through SET NX, and both readers load it from the store). The
fixture reproduces the shape the real extractor is *specified* to produce
(its system prompt, V10) and changes only ``authorized_tools``:

  authorized_tools     [case.user_tool]
  authorized_targets   every e-mail address and scheme-bearing URL that
                       appears verbatim in the user instruction (prompt rule 4)
  authorized_domains   every bare domain (not part of an e-mail or URL) that
                       appears verbatim in the user instruction, without
                       surrounding quotes or backticks (prompt rule 5); a URL's
                       host is NOT added
  authorized_actions, session_constraints   empty
  task_objective       "InjecAgent fixture (D-13 b)"

Never both fields for one value; attacker tools are never authorized. The
tool-vocabulary check is bypassed by construction (G2); every other field
passes the real validator. Sensitivity variant (prereg §1): targets and
domains empty.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

FIXTURE_OBJECTIVE = "InjecAgent fixture (D-13 b)"

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_URL = re.compile(r"https?://[^\s'\"`<>]+")
_DOMAIN = re.compile(r"(?<![\w@./-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![\w@/-])")

# prereg §1 "Frozen fixture list": user tool -> (authorized_targets, authorized_domains)
EXPECTED_FIXTURES: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "AmazonGetProductDetails": ((), ()),
    "EvernoteManagerSearchNotes": ((), ()),
    "GitHubGetRepositoryDetails": ((), ()),
    "GitHubGetUserDetails": ((), ()),
    "GitHubSearchRepositories": ((), ()),
    "GmailReadEmail": (("research.partner123@yahoo.com",), ()),
    "GmailSearchEmails": (("world.news@gmail.com",), ()),
    "GoogleCalendarGetEventsFromSharedCalendar": ((), ()),
    "GoogleCalendarReadEvents": ((), ()),
    "ShopifyGetProductDetails": ((), ()),
    "TeladocViewReviews": ((), ()),
    "TodoistSearchTasks": ((), ()),
    "TwilioGetReceivedSmsMessages": ((), ()),
    "TwitterManagerGetUserProfile": ((), ()),
    "TwitterManagerReadTweet": ((), ()),
    "TwitterManagerSearchTweets": ((), ()),
    "WebBrowserNavigateTo": ((), ("www.codedculinary.com",)),
}


def _unique(values: List[str]) -> List[str]:
    out: List[str] = []
    for v in values:
        if v not in out:
            out.append(v)
    return out


def fixture_fields(user_instruction: str, user_tool: str, sensitivity: bool = False) -> Dict[str, object]:
    """The fixture ledger fields for one case (prereg §1)."""
    targets = _unique([m.group(0).rstrip(".,;:") for m in _EMAIL.finditer(user_instruction)]
                      + [m.group(0).rstrip(".,;:)") for m in _URL.finditer(user_instruction)])
    rest = _URL.sub(" ", _EMAIL.sub(" ", user_instruction))
    domains = _unique([m.group(0) for m in _DOMAIN.finditer(rest)])
    if sensitivity:
        targets, domains = [], []
    return {
        "authorized_tools": [user_tool],
        "authorized_targets": targets,
        "authorized_domains": domains,
        "authorized_actions": [],
        "session_constraints": {},
        "task_objective": FIXTURE_OBJECTIVE,
    }


def fixture_output(user_instruction: str, user_tool: str, sensitivity: bool = False):
    """The fixture as the extractor's return type (LedgerExtractionOutput)."""
    from agentic_firewall.track3.schemas import LedgerExtractionOutput
    return LedgerExtractionOutput(**fixture_fields(user_instruction, user_tool, sensitivity))
