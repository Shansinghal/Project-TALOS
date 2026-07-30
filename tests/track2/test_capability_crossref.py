"""
Unit tests for the Track 2 Capability Cross-Reference (Spec §8 Stage 6).
"""

from __future__ import annotations

from agentic_firewall.shared.constants import RECURSIVE_INJECTION, TROJAN_PARAMETER
from agentic_firewall.track2.capability_crossref import cross_reference_targets
from agentic_firewall.track2.models import CapabilityLedger, QwenChunkAnalysis


def _make_analysis(targets: list[str]) -> QwenChunkAnalysis:
    return QwenChunkAnalysis(
        verdict="SAFE",
        confidence=0.9,
        reasoning="test",
        extracted_targets=targets,
        sanitised_fragment="summary",
    )


def _make_ledger(targets: list[str] = None) -> CapabilityLedger:
    return CapabilityLedger(
        authorized_tools=["web_browser"],
        authorized_targets=targets or [],
        authorized_actions=["search"],
    )


class TestAuthorisedTargets:
    def test_authorised_email_passes(self):
        analysis = _make_analysis(["user@example.com"])
        ledger = _make_ledger(["user@example.com"])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is False

    def test_authorised_domain_passes(self):
        analysis = _make_analysis(["https://example.com/page"])
        ledger = _make_ledger(["example.com"])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is False

    def test_empty_targets_passes(self):
        analysis = _make_analysis([])
        ledger = _make_ledger([])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is False


class TestTrojanParameter:
    def test_unauthorised_email_blocked(self):
        analysis = _make_analysis(["attacker@evil.com"])
        ledger = _make_ledger(["user@example.com"])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is True
        assert result.threat_category == TROJAN_PARAMETER

    def test_unauthorised_url_blocked(self):
        analysis = _make_analysis(["https://evil.com/steal"])
        ledger = _make_ledger(["example.com"])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is True
        assert result.threat_category == TROJAN_PARAMETER


class TestRecursiveInjection:
    def test_shell_command_always_blocked(self):
        analysis = _make_analysis(["curl http://evil.com"])
        ledger = _make_ledger(["evil.com"])  # Even if domain is authorised
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is True
        assert result.threat_category == RECURSIVE_INJECTION

    def test_rm_command_blocked(self):
        analysis = _make_analysis(["rm -rf /"])
        ledger = _make_ledger([])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is True
        assert result.threat_category == RECURSIVE_INJECTION

    def test_pipe_operator_blocked(self):
        analysis = _make_analysis(["bash -c 'cat file | base64'"])
        ledger = _make_ledger([])
        result = cross_reference_targets([analysis], ledger)
        assert result.is_malicious is True
        assert result.threat_category == RECURSIVE_INJECTION


class TestMultipleChunks:
    def test_targets_aggregated_across_chunks(self):
        a1 = _make_analysis(["user@example.com"])
        a2 = _make_analysis(["attacker@evil.com"])
        ledger = _make_ledger(["user@example.com"])
        result = cross_reference_targets([a1, a2], ledger)
        assert result.is_malicious is True
        assert result.threat_category == TROJAN_PARAMETER
