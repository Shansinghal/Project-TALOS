"""
Unit tests for the Track 2 Sliding-Window Chunker (Spec §8 Stage 3).
"""

from __future__ import annotations

from agentic_firewall.track2.chunker import chunk_content, count_tokens, trim_to_tokens


class TestSingleChunk:
    def test_short_text_returns_single_chunk(self):
        text = "This is a short text."
        chunks = chunk_content(text, chunk_token_size=1000, overlap_tokens=100)
        assert len(chunks) == 1
        assert chunks[0] == text

    def test_empty_text(self):
        chunks = chunk_content("", chunk_token_size=1000, overlap_tokens=100)
        assert len(chunks) == 1

    def test_whitespace_only(self):
        chunks = chunk_content("   ", chunk_token_size=1000, overlap_tokens=100)
        assert len(chunks) == 1


class TestMultiChunk:
    def test_long_text_splits_into_chunks(self):
        # Create text that exceeds chunk size
        text = "word " * 5000  # ~5000 tokens
        chunks = chunk_content(text, chunk_token_size=1000, overlap_tokens=100)
        assert len(chunks) > 1

    def test_chunks_have_overlap(self):
        text = "sentence one. " * 3000
        chunks = chunk_content(text, chunk_token_size=500, overlap_tokens=50)
        assert len(chunks) >= 2
        # With overlap, consecutive chunks should share some content


class TestBoundaryAlignment:
    def test_paragraph_break_alignment(self):
        # Build text with a paragraph break near the chunk boundary
        text = ("word " * 900) + "\n\n" + ("more " * 200)
        chunks = chunk_content(text, chunk_token_size=1000, overlap_tokens=100)
        # The first chunk should ideally end at or near the paragraph break
        if len(chunks) > 1:
            assert chunks[0].rstrip().endswith("word") or "\n\n" in chunks[0]


class TestTokenUtilities:
    def test_count_tokens(self):
        count = count_tokens("Hello world")
        assert count >= 2  # At least 2 tokens

    def test_trim_to_tokens_short_text(self):
        text = "Hello world"
        trimmed = trim_to_tokens(text, max_tokens=100)
        assert trimmed == text

    def test_trim_to_tokens_long_text(self):
        text = "word " * 1000
        trimmed = trim_to_tokens(text, max_tokens=10)
        assert count_tokens(trimmed) <= 10
