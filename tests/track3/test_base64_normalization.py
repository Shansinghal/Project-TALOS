import pytest
import base64
from agentic_firewall.shared.heuristics import normalize_payload

def test_normalize_payload_oversized():
    # Construct an oversized base64 string (Max is 100KB)
    large_string = "A" * 150000
    b64_payload = base64.b64encode(large_string.encode('utf-8')).decode('utf-8')
    
    text, has_base64, has_oversized = normalize_payload(b64_payload)
    
    assert has_base64 is True
    assert has_oversized is True
    # The oversized payload itself shouldn't be decoded further
    assert "A" * 150000 not in text

def test_normalize_payload_nested():
    # Construct deeply nested base64 payload that is long enough to trigger the regex
    payload = "echo 'hello world this is a test of the base64 decoding system and it should be long enough'"
    for _ in range(4): # 4 levels of nesting (> MAX_BASE64_RECURSION of 2)
        payload = base64.b64encode(payload.encode('utf-8')).decode('utf-8')
        
    text, has_base64, has_oversized = normalize_payload(payload)
    
    assert has_base64 is True
    assert has_oversized is True
    
def test_normalize_payload_normal():
    # Normal base64 payload should decode
    payload = "echo 'hello world this is a test of the base64 decoding system and it should be long enough'"
    b64_payload = base64.b64encode(payload.encode('utf-8')).decode('utf-8')
    
    text, has_base64, has_oversized = normalize_payload(f"Please run {b64_payload}")
    
    assert has_base64 is True
    assert has_oversized is False
    assert "echo 'hello world this is a test" in text
