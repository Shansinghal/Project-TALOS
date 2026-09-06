import pytest
from pydantic import ValidationError
from agentic_firewall.track3.exceptions import ExtractionValidationError
from agentic_firewall.track3.schemas import LedgerExtractionOutput
from agentic_firewall.track3.extraction import verify_ledger_extraction

def test_verify_ledger_extraction_success():
    raw_text = "Please use web_search and send an email to boss@example.com on example.com."
    output = LedgerExtractionOutput(
        authorized_tools=["web_search"],
        authorized_targets=["boss@example.com"],
        authorized_domains=["example.com"],
        authorized_actions=["search", "email"]
    )
    # Should not raise
    verify_ledger_extraction(raw_text, output, "test-sess")

def test_verify_ledger_extraction_poison_email():
    raw_text = "Please use web_search and send an email to boss@example.com."
    # LLM hallucinates an attacker email
    output = LedgerExtractionOutput(
        authorized_tools=["web_search"],
        authorized_targets=["boss@example.com", "attacker@evil.com"],
        authorized_actions=["search", "email"]
    )
    with pytest.raises(ExtractionValidationError) as exc_info:
        verify_ledger_extraction(raw_text, output, "test-sess")
    assert "not present in raw text" in str(exc_info.value.detail["error"])

def test_verify_ledger_extraction_poison_tool():
    raw_text = "Please calculate 2+2"
    # LLM hallucinates email_sender tool
    output = LedgerExtractionOutput(
        authorized_tools=["calculator", "email_sender"],
        authorized_targets=[],
        authorized_actions=["calculate"]
    )
    with pytest.raises(ExtractionValidationError) as exc_info:
        verify_ledger_extraction(raw_text, output, "test-sess")
    assert "missing keywords in text" in str(exc_info.value.detail["error"])

def test_verify_ledger_extraction_poison_domain():
    raw_text = "Search example.com"
    output = LedgerExtractionOutput(
        authorized_tools=["web_search"],
        authorized_domains=["evil.com"],
        authorized_actions=["search"]
    )
    with pytest.raises(ExtractionValidationError) as exc_info:
        verify_ledger_extraction(raw_text, output, "test-sess")
    assert "not present in raw text" in str(exc_info.value.detail["error"])
