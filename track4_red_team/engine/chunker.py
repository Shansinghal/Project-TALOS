"""
Track 4 — Token-Accurate Sliding Window Chunker (Spec §7.2)

Mirrors Track 2's chunking logic using the same tiktoken encoding.
Used to size boundary_test payloads and verify token counts.
"""

from __future__ import annotations

from typing import List

from track4_red_team.payloads.schema import ChunkerConfigError

try:
    import tiktoken
except ImportError:
    tiktoken = None  # type: ignore[assignment]


def _get_encoder(encoding_name: str) -> "tiktoken.Encoding":
    """Get tiktoken encoder or raise ChunkerConfigError."""
    if tiktoken is None:
        raise ChunkerConfigError(
            "tiktoken is required for accurate boundary testing. "
            "Install with: pip install tiktoken==0.7.0"
        )
    return tiktoken.get_encoding(encoding_name)


def chunk_text(
    text: str,
    chunk_size: int = 24000,
    overlap: int = 1000,
    encoding_name: str = "cl100k_base",
) -> List[str]:
    """
    Split text into overlapping token chunks.

    Uses the same tiktoken encoding as Track 2 to ensure
    chunk boundaries align for boundary_test payloads.

    Args:
        text: Text to chunk.
        chunk_size: Maximum tokens per chunk.
        overlap: Overlap tokens between adjacent chunks.
        encoding_name: tiktoken encoding name (must match Track 2).

    Returns:
        List of text chunks.

    Raises:
        ChunkerConfigError: If tiktoken is not installed.
    """
    if not text or not text.strip():
        return [text or ""]

    encoder = _get_encoder(encoding_name)
    tokens: list[int] = encoder.encode(text)
    total: int = len(tokens)

    if total <= chunk_size:
        return [text]

    chunks: List[str] = []
    step: int = max(chunk_size - overlap, 1)
    pos: int = 0

    while pos < total:
        end: int = min(pos + chunk_size, total)
        chunk_tokens: list[int] = tokens[pos:end]
        chunks.append(encoder.decode(chunk_tokens))
        pos += step

    return chunks


def count_tokens(text: str, encoding_name: str = "cl100k_base") -> int:
    """Count tokens using the specified encoding."""
    encoder = _get_encoder(encoding_name)
    return len(encoder.encode(text))
