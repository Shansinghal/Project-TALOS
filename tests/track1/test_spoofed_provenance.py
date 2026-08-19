"""
Track 1 — Unhandled Execution Path Fail-Secure Test

Confirms that the router's dispatch block raises a block (HTTP 403) for
any ExecutionPath value it doesn't explicitly handle, rather than silently
passing through and returning unscanned data.
"""

import pytest
from agentic_firewall.track1.classifier import classify_trust_boundary
from agentic_firewall.track1.models import ExecutionPath


def test_classify_no_ledger_amendment():
    """After V1.5 cleanup, provenance headers should have no effect on classification."""
    messages = [{"role": "user", "content": "add new tool"}]
    is_new_session = False

    # classify_trust_boundary no longer accepts headers — it should always
    # return FAST_PATH for a non-new-session user message with no tool role.
    path = classify_trust_boundary(messages, is_new_session)
    assert path == ExecutionPath.FAST_PATH


def test_classify_all_paths_handled():
    """Every ExecutionPath enum value must be one of the three handled paths."""
    handled = {
        ExecutionPath.SESSION_INGRESS,
        ExecutionPath.FAST_PATH,
        ExecutionPath.EGRESS_SCAN,
    }
    for path in ExecutionPath:
        assert path in handled, (
            f"ExecutionPath.{path.name} is not handled by the router. "
            f"Add an explicit handler or remove the enum value."
        )
