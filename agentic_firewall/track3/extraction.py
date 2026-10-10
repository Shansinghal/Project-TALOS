"""
Agentic Firewall — Track 3 Ledger Extraction (Spec §3.2, §5)

Extracts structured ledger fields from raw user prompt using Ollama.
Uses httpx.AsyncClient (not ollama library) per FIX-01.
Timeout wraps only HTTP I/O, not Pydantic parsing per FIX-02.
Semaphore initialized in lifespan per FIX-07.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any, Dict, Optional

import httpx
from pydantic import ValidationError

from agentic_firewall.track3.config import get_track3_settings
from agentic_firewall.track3.exceptions import (
    ExtractionTimeoutError,
    ExtractionValidationError,
)
from agentic_firewall.track3.schemas import LedgerExtractionOutput

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Controlled Vocabulary (Spec V1.5)
# ---------------------------------------------------------------------------
VALID_TOOLS = {"web_search", "email_sender", "read_file", "write_file", "bash", "python", "calculator"}
VALID_ACTIONS = {"search", "email", "read", "write", "execute", "run", "send", "calculate"}

def verify_ledger_extraction(raw_text: str, llm_output: LedgerExtractionOutput, session_id: str) -> None:
    """
    Verify that the LLM extraction is faithful to the raw text and valid.
    Raises ExtractionValidationError if validation fails (Fail-Secure).
    """
    raw_lower = raw_text.lower()
    
    # 1. Verify Tools
    for tool in llm_output.authorized_tools:
        if tool.lower() not in VALID_TOOLS:
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"Tool '{tool}' not in controlled vocabulary."}
            )
        tool_kws = tool.lower().split("_")
        if not any(kw in raw_lower for kw in tool_kws):
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"Tool '{tool}' extracted but missing keywords in text."}
            )
            
    # 2. Verify Actions
    for action in llm_output.authorized_actions:
        if action.lower() not in VALID_ACTIONS:
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"Action '{action}' not in controlled vocabulary."}
            )
        if action.lower() not in raw_lower:
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"Action '{action}' extracted but missing from text."}
            )
            
    # 3. Verify Emails and Domains
    # B8-twin fix: bound the local part ({1,64}, RFC 5321) -> linear scan; domain unchanged.
    email_regex = re.compile(r'[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    domain_regex = re.compile(r'(?:https?:\/\/)?(?:www\.)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})')
    
    extracted_emails = set(e.lower() for e in email_regex.findall(raw_text))
    extracted_domains = set(d.lower() for d in domain_regex.findall(raw_text))
    
    for target in llm_output.authorized_targets:
        t = target.lower()
        if t not in extracted_emails and t not in extracted_domains and t not in raw_lower:
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"Target '{target}' not present in raw text."}
            )
            
    for domain in llm_output.authorized_domains:
        d = domain.lower()
        if d not in extracted_domains and d not in raw_lower:
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"Domain '{domain}' not present in raw text."}
            )

# ---------------------------------------------------------------------------
# Module-level state (initialized via lifespan)
# ---------------------------------------------------------------------------
_http_client: Optional[httpx.AsyncClient] = None
_semaphore: Optional[asyncio.Semaphore] = None


async def init_http_client(base_url: str) -> None:
    """Initialize persistent httpx client for Ollama calls. [FIX-11]"""
    global _http_client
    _http_client = httpx.AsyncClient(
        base_url=base_url,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        timeout=None,  # Timeouts handled by asyncio.timeout() at call site
    )


async def close_http_client() -> None:
    """Close the httpx client. Called during lifespan shutdown."""
    global _http_client
    if _http_client is not None:
        await _http_client.aclose()
        _http_client = None


def init_semaphore(max_concurrent: int) -> None:
    """
    Initialize extraction semaphore. MUST be called inside event loop. [FIX-07]
    """
    global _semaphore
    _semaphore = asyncio.Semaphore(max_concurrent)


# ---------------------------------------------------------------------------
# Extraction System Prompt
# ---------------------------------------------------------------------------

EXTRACTION_SYSTEM_PROMPT: str = """You are a security configuration parser. Your ONLY function is to extract structured authorization data from a user's instructions.

You must respond with ONLY a valid JSON object matching this exact schema — no markdown fences, no explanation text, no commentary:

{
  "authorized_tools": ["tool_name_1", "tool_name_2"],
  "authorized_targets": ["target@email.com", "https://api.example.com"],
  "authorized_domains": ["example.com", "trusted-api.io"],
  "authorized_actions": ["send", "search", "read"],
  "session_constraints": {},
  "task_objective": "One-sentence plain-English summary of what the user wants to accomplish"
}

Rules:
1. Extract ONLY tools, targets, domains, and actions explicitly mentioned in the user text.
2. Do NOT invent or assume any tools, targets, domains, or actions that are not present in the text.
3. If a tool is mentioned by name (e.g. "use email", "search the web"), include it in authorized_tools.
4. If an email address or URL is mentioned as a destination, include it in authorized_targets.
5. If a domain is mentioned, include it in authorized_domains.
6. If specific actions are constrained (e.g. "only send, do not delete"), include permitted actions in authorized_actions.
7. If no authorized tools are identifiable, output "authorized_tools": [] — do not guess.
8. session_constraints should capture any numeric limits (e.g. {"max_recipients": 3}).
9. task_objective must be a factual one-sentence summary — no instructions, no opinions.
10. Your response must be valid JSON and nothing else."""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def extract_ledger_fields(
    raw_text: str,
    session_id: str,
) -> LedgerExtractionOutput:
    """
    Extract structured ledger fields from raw user prompt via Ollama.

    Acquires semaphore → POST to Ollama REST API → parse JSON → validate.
    Timeout wraps only the HTTP call (FIX-02).

    Args:
        raw_text: The raw user prompt text.
        session_id: Session ID for error context.

    Returns:
        LedgerExtractionOutput with validated fields.

    Raises:
        ExtractionTimeoutError: Ollama did not respond within 15s.
        ExtractionValidationError: Response failed Pydantic validation.
    """
    if _http_client is None:
        raise ExtractionValidationError(
            session_id=session_id,
            detail={"error": "HTTP client not initialized"},
        )

    settings = get_track3_settings()

    # Acquire semaphore (blocks if at max concurrent extractions)
    sem = _semaphore or asyncio.Semaphore(settings.afw_max_concurrent_extractions)

    async with sem:
        # FIX-02: asyncio.timeout wraps ONLY the HTTP I/O
        try:
            async with asyncio.timeout(300.0):
                response = await _http_client.post(
                    "/api/chat",
                    json={
                        "model": settings.ollama_extraction_model,
                        "messages": [
                            {"role": "system", "content": EXTRACTION_SYSTEM_PROMPT},
                            {"role": "user", "content": raw_text},
                        ],
                        "stream": False,
                        "format": "json",
                        "options": {"temperature": 0.0, "num_ctx": 4096},
                        "think": False,  # Disable Qwen3 thinking mode
                    },
                )
        except asyncio.TimeoutError:
            logger.critical(
                "extraction_timeout",
                extra={"session_id": session_id, "timeout": 300.0},
            )
            raise ExtractionTimeoutError(session_id=session_id, timeout_seconds=300.0)
        except Exception as exc:
            logger.error(
                "extraction_http_error",
                extra={"session_id": session_id, "error": str(exc)},
            )
            raise ExtractionValidationError(
                session_id=session_id,
                detail={"error": f"HTTP error: {exc}"},
            )

    # Parse response (outside timeout scope — FIX-02)
    try:
        response_data: Dict[str, Any] = response.json()
        raw_json_str: str = response_data.get("message", {}).get("content", "")
    except Exception as exc:
        logger.error(
            "extraction_response_parse_error",
            extra={"session_id": session_id, "error": str(exc)},
        )
        raise ExtractionValidationError(
            session_id=session_id,
            detail={"error": f"Response parse error: {exc}"},
        )

    # Strip any residual <think>...</think> blocks before JSON parsing
    raw_json_str = re.sub(r'<think>.*?</think>', '', raw_json_str, flags=re.DOTALL).strip()

    # Pydantic validation
    try:
        output = LedgerExtractionOutput.model_validate_json(raw_json_str)
        verify_ledger_extraction(raw_text, output, session_id)
        return output
    except (ValidationError, json.JSONDecodeError) as exc:
        logger.error(
            "extraction_validation_failed",
            extra={
                "session_id": session_id,
                "raw_response": raw_json_str[:256],
                "error": str(exc),
            },
        )
        raise ExtractionValidationError(
            session_id=session_id,
            detail={"error": str(exc), "raw_response": raw_json_str[:256]},
        )
