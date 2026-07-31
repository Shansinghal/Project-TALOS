"""
Agentic Firewall — Track 2 Sliding-Window Token Chunker (Spec §8 Stage 3)

Splits normalised content into overlapping token chunks for Qwen analysis.
Uses tiktoken with cl100k_base encoding as a conservative upper-bound
approximation for Qwen token counts.
"""

from __future__ import annotations

from typing import List

import tiktoken

# Module-level encoder — loaded once, reused across all calls
_ENCODER: tiktoken.Encoding = tiktoken.get_encoding("cl100k_base")


def chunk_content(
    text: str,
    chunk_token_size: int = 24000,
    overlap_tokens: int = 1000,
) -> List[str]:
    """
    Split text into overlapping token chunks with boundary alignment.

    If the total token count is at or below ``chunk_token_size``, the
    entire text is returned as a single chunk (no splitting).

    Chunk boundaries are aligned to paragraph breaks (``\\n\\n``) or
    sentence boundaries (``. ``) within 200 tokens of the nominal
    split point to avoid cutting mid-sentence.

    Args:
        text: The normalised text to chunk.
        chunk_token_size: Maximum tokens per chunk.
        overlap_tokens: Number of tokens shared between adjacent chunks.

    Returns:
        List of chunk strings. At least one element (possibly empty string).
    """
    if not text or not text.strip():
        return [text or ""]

    tokens: list[int] = _ENCODER.encode(text)
    total_tokens: int = len(tokens)

    # Single chunk — no splitting needed
    if total_tokens <= chunk_token_size:
        return [text]

    chunks: List[str] = []
    step: int = chunk_token_size - overlap_tokens
    if step <= 0:
        step = chunk_token_size  # Fallback: no overlap if misconfigured

    pos: int = 0
    while pos < total_tokens:
        end: int = min(pos + chunk_token_size, total_tokens)
        chunk_tokens: list[int] = tokens[pos:end]
        chunk_text: str = _ENCODER.decode(chunk_tokens)

        # Boundary alignment: if not the last chunk, try to align
        if end < total_tokens:
            chunk_text = _align_boundary(chunk_text)

        chunks.append(chunk_text)
        pos += step

    return chunks


def count_tokens(text: str) -> int:
    """Count tokens in text using cl100k_base encoding."""
    return len(_ENCODER.encode(text))


def trim_to_tokens(text: str, max_tokens: int) -> str:
    """Trim text to at most ``max_tokens`` tokens."""
    tokens: list[int] = _ENCODER.encode(text)
    if len(tokens) <= max_tokens:
        return text
    return _ENCODER.decode(tokens[:max_tokens])


def _align_boundary(chunk_text: str) -> str:
    """
    Attempt to align the chunk end to a paragraph or sentence boundary.

    Scans backwards from the end of the chunk looking for ``\\n\\n``
    or ``. `` within the last ~20% of the chunk text. If found,
    truncates at that boundary.
    """
    # Look in the last 20% of the chunk for a natural break
    search_start: int = max(0, len(chunk_text) - len(chunk_text) // 5)
    search_region: str = chunk_text[search_start:]

    # Prefer paragraph break
    para_idx: int = search_region.rfind("\n\n")
    if para_idx != -1:
        return chunk_text[: search_start + para_idx + 2]

    # Fallback to sentence break
    sent_idx: int = search_region.rfind(". ")
    if sent_idx != -1:
        return chunk_text[: search_start + sent_idx + 2]

    # No alignment possible — return as-is
    return chunk_text
