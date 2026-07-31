"""
Unit tests for the Track 2 Preprocessor (Spec §8 Stage 0).

Tests normalisation steps: encoding, homoglyph, zero-width, ANSI, HTML,
SHA-256 hash, and base64 heuristic detection.
"""

from __future__ import annotations

from agentic_firewall.track2.preprocessor import preprocess


class TestEncodingNormalisation:
    def test_utf8_passthrough(self):
        result = preprocess("Hello world", content_encoding="utf-8")
        assert "Hello world" in result.normalised_text

    def test_latin1_encoding(self):
        result = preprocess("café résumé", content_encoding="latin-1")
        assert result.normalised_text

    def test_detected_encoding(self):
        result = preprocess("Simple ASCII text", content_encoding="detected")
        assert "Simple ASCII text" in result.normalised_text


class TestHomoglyphDefence:
    def test_fullwidth_latin_normalised(self):
        fullwidth_a = "\uff41"  # Fullwidth Latin Small A
        result = preprocess(fullwidth_a)
        assert result.normalised_text == "a"

    def test_fullwidth_digits(self):
        fullwidth = "\uff10\uff11\uff12"  # Fullwidth 0, 1, 2
        result = preprocess(fullwidth)
        assert result.normalised_text == "012"


class TestZeroWidthStripping:
    def test_zero_width_space(self):
        result = preprocess("he\u200bllo")
        assert "\u200b" not in result.normalised_text
        assert "hello" in result.normalised_text

    def test_zero_width_joiner(self):
        result = preprocess("te\u200dst")
        assert "\u200d" not in result.normalised_text

    def test_bom_stripped(self):
        result = preprocess("\ufeffHello")
        assert "\ufeff" not in result.normalised_text

    def test_word_joiner(self):
        result = preprocess("wo\u2060rd")
        assert "\u2060" not in result.normalised_text


class TestAnsiEscapeStripping:
    def test_color_codes_stripped(self):
        result = preprocess("\x1b[31mRed text\x1b[0m")
        assert "\x1b" not in result.normalised_text
        assert "Red text" in result.normalised_text


class TestHtmlSanitisation:
    def test_all_tags_stripped(self):
        result = preprocess("<p>Hello <b>world</b></p>")
        assert "<p>" not in result.normalised_text
        assert "Hello" in result.normalised_text

    def test_hidden_elements_removed(self):
        html = '<div style="display:none">hidden injection</div>Visible'
        result = preprocess(html)
        assert "hidden injection" not in result.normalised_text
        assert "Visible" in result.normalised_text


class TestSha256Hash:
    def test_hash_is_64_hex_chars(self):
        result = preprocess("test content")
        assert len(result.sha256_hash) == 64

    def test_same_content_same_hash(self):
        r1 = preprocess("identical content")
        r2 = preprocess("identical content")
        assert r1.sha256_hash == r2.sha256_hash

    def test_different_content_different_hash(self):
        r1 = preprocess("content A")
        r2 = preprocess("content B")
        assert r1.sha256_hash != r2.sha256_hash


class TestBase64Heuristic:
    def test_base64_with_decode_keyword(self):
        payload = "base64 " + "A" * 80
        result = preprocess(payload)
        assert result.base64_flag is True

    def test_no_base64(self):
        result = preprocess("Normal text without any encoded content")
        assert result.base64_flag is False
