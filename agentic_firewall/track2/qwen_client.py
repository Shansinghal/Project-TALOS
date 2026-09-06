"""
Agentic Firewall — Track 2 Qwen Client (Spec §8 Stage 4)

Async wrapper around ollama.AsyncClient.chat() with:
  - Hardcoded temperature=0.0 (§15 Constraint 1)
  - asyncio.timeout for inference deadlock protection (§10.2)
  - Pydantic strict validation of every response (§10.1)
  - Semaphore-gated concurrency
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any, Dict, Optional

import ollama
from pydantic import ValidationError

from agentic_firewall.shared.constants import MODEL_POISONING, UNKNOWN_THREAT
from agentic_firewall.track2.models import QwenChunkAnalysis

logger = logging.getLogger(__name__)

_ollama_client: Optional[ollama.AsyncClient] = None

def _get_client(base_url: str) -> ollama.AsyncClient:
    global _ollama_client
    if _ollama_client is None:
        _ollama_client = ollama.AsyncClient(host=base_url)
    return _ollama_client


def reset_client() -> None:
    """Reset the Ollama client singleton (for test isolation)."""
    global _ollama_client
    _ollama_client = None


async def analyse_chunk(
    chunk_text: str,
    system_prompt: str,
    capability_context: str,
    user_message: str,
    semaphore: asyncio.Semaphore,
    ollama_base_url: str,
    ollama_model: str,
    request_timeout: float,
    num_predict: int,
    num_ctx: int,
) -> QwenChunkAnalysis:
    """
    Send a single chunk to Qwen 3.5 via Ollama and validate the response.

    Temperature is HARDCODED to 0.0 — never read from config (§15.1).
    The semaphore is acquired before calling Ollama and released after.

    On any failure (timeout, validation error, unexpected exception),
    returns a MALICIOUS verdict (fail-secure).

    Args:
        chunk_text: The text chunk to analyse (for logging only).
        system_prompt: Static system prompt from prompt_builder.
        capability_context: Dynamic capability context for this session.
        user_message: The chunk wrapped in UNTRUSTED_CONTENT delimiters.
        semaphore: Global asyncio.Semaphore for concurrency control.
        ollama_base_url: Ollama daemon URL.
        ollama_model: Model name (e.g. "qwen3.5:8b").
        request_timeout: Hard timeout in seconds per chunk.

    Returns:
        QwenChunkAnalysis — validated if Qwen responded correctly,
        or a fail-secure MALICIOUS verdict on any error.
    """
    async with semaphore:
        try:
            async with asyncio.timeout(request_timeout):
                client = _get_client(ollama_base_url)
                response = await client.chat(
                    model=ollama_model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "system", "content": capability_context},
                        {"role": "user", "content": user_message},
                    ],
                    format="json",
                    options={
                        "temperature": 0.0,  # HARDCODED — never from config
                        "num_predict": num_predict,
                        "num_ctx": num_ctx,
                    },
                )
        except asyncio.TimeoutError:
            logger.critical(
                "qwen_inference_timeout",
                extra={
                    "timeout_seconds": request_timeout,
                    "chunk_length": len(chunk_text),
                },
            )
            return _fail_secure(UNKNOWN_THREAT, "Inference timeout")
        except Exception as exc:
            logger.error(
                "qwen_inference_error",
                extra={"error": str(exc), "chunk_length": len(chunk_text)},
            )
            return _fail_secure(UNKNOWN_THREAT, f"Inference error: {exc}")

    # Extract response content
    raw_response: str = ""
    try:
        if isinstance(response, dict):
            raw_response = response.get("message", {}).get("content", "")
        else:
            raw_response = response.message.content
    except Exception:
        logger.error(
            "qwen_response_extraction_failed",
            extra={"raw_type": type(response).__name__},
        )
        return _fail_secure(MODEL_POISONING, "Response extraction failed")

    # Strip any residual <think>...</think> blocks from the response
    raw_response = re.sub(r'<think>.*?</think>', '', raw_response, flags=re.DOTALL).strip()

    # Parse JSON
    try:
        parsed: Dict[str, Any] = json.loads(raw_response)
    except (json.JSONDecodeError, TypeError) as exc:
        logger.error(
            "qwen_json_parse_failed",
            extra={
                "raw_response": raw_response[:256],
                "error": str(exc),
            },
        )
        return _fail_secure(MODEL_POISONING, "Invalid JSON from Qwen")

    # Pydantic strict validation (§10.1)
    try:
        analysis: QwenChunkAnalysis = QwenChunkAnalysis.model_validate(
            parsed, strict=True
        )
        return analysis
    except ValidationError as exc:
        print(f"PYDANTIC ERROR: {exc} | RAW RESPONSE: {raw_response}", flush=True)
        logger.error(
            "qwen_pydantic_validation_failed",
            extra={
                "raw_response": raw_response[:256],
                "validation_error": str(exc),
            },
        )
        return _fail_secure(MODEL_POISONING, "Schema validation failed")


def _fail_secure(
    threat_category: str,
    reasoning: str,
) -> QwenChunkAnalysis:
    """Create a fail-secure MALICIOUS QwenChunkAnalysis."""
    return QwenChunkAnalysis(
        verdict="MALICIOUS",
        confidence=1.0,
        threat_category=threat_category,
        reasoning=reasoning,
        extracted_targets=[],
        sanitised_fragment="",
    )
