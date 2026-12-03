import unicodedata

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from voice_audit import normalize
from voice_audit.normalize import (
    _normalize_once,
    normalize_text,
    spoken_digits_to_numbers,
    to_ascii_digits,
)


def reference_normalize_once(text: str) -> str:
    """The pass as written before the ASCII fast path (kept as an oracle)."""
    text = unicodedata.normalize("NFKC", text).casefold()
    text = text.translate(normalize._TRANSLATION)
    text = unicodedata.normalize("NFKC", text)
    text = to_ascii_digits(text)
    text = spoken_digits_to_numbers(text)
    return normalize._WHITESPACE.sub(" ", text).strip()


class TestAsciiFastPath:
    @given(st.text())
    @example("Your OTP is nine eight double five")  # ASCII: fast path
    @example("y\N{CYRILLIC SMALL LETTER O}ur \N{FULLWIDTH DIGIT NINE}tp")  # slow path
    @example("\N{KELVIN SIGN}")  # non-ASCII that casefolds to ASCII "k"
    def test_matches_reference(self, text: str) -> None:
        assert _normalize_once(text) == reference_normalize_once(text)


E_ACUTE = "\N{LATIN SMALL LETTER E WITH ACUTE}"


class TestToAsciiDigits:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("abc 123", "abc 123"),
            (
                "\N{DEVANAGARI DIGIT NINE}\N{DEVANAGARI DIGIT EIGHT}"
                "\N{DEVANAGARI DIGIT SEVEN}",
                "987",
            ),
            ("\N{ARABIC-INDIC DIGIT NINE}", "9"),
            ("x\N{TAMIL DIGIT ONE}y", "x1y"),
            (f"caf{E_ACUTE}", f"caf{E_ACUTE}"),  # non-ASCII, no digits
        ],
    )
    def test_maps_decimal_digits(self, raw: str, expected: str) -> None:
        assert to_ascii_digits(raw) == expected


class TestSpokenDigits:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("nine eight seven six", "9876"),
            ("my number is nine eight, seven-six", "my number is 9876"),
            ("double five", "55"),
            ("triple one two", "1112"),
            ("nine 8 seven", "987"),
            ("call me at double 9 one", "call me at 991"),
        ],
    )
    def test_converts_spoken_runs(self, raw: str, expected: str) -> None:
        assert spoken_digits_to_numbers(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            "no one is here",  # lone digit word
            "someone two",  # digit word inside another word
            "1 2 3",  # purely numeric: not spoken, keep as is
            "double check it",  # repeater without a digit
            "one-time password",  # single unit
            "two3",  # no word boundary after the digit word
        ],
    )
    def test_leaves_non_numbers_alone(self, raw: str) -> None:
        assert spoken_digits_to_numbers(raw) == raw


class TestNormalizeText:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("  Hello   WORLD \n", "hello world"),
            ("\N{FULLWIDTH DIGIT NINE}\N{FULLWIDTH DIGIT EIGHT}", "98"),
            (
                "gu\N{CYRILLIC SMALL LETTER A}r\N{CYRILLIC SMALL LETTER A}nteed",
                "guaranteed",
            ),
            ("\N{GREEK SMALL LETTER OMICRON}\N{GREEK SMALL LETTER TAU}p", "otp"),
            ("gua\N{ZERO WIDTH SPACE}ranteed", "guaranteed"),
            ("ri\N{SOFT HYPHEN}sk", "risk"),
            ("Don\N{RIGHT SINGLE QUOTATION MARK}t call", "don't call"),
            ("STRASSE stra\N{LATIN SMALL LETTER SHARP S}e", "strasse strasse"),
            ("Nine Eight Seven", "987"),
            ("", ""),
        ],
    )
    def test_canonical_form(self, raw: str, expected: str) -> None:
        assert normalize_text(raw) == expected

    @given(st.text())
    @example("double double five")
    # Characters whose case folding is not stable under NFKC on its own.
    @example(
        "\N{LATIN CAPITAL LETTER SHARP S}\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}"
    )
    def test_idempotent(self, text: str) -> None:
        once = normalize_text(text)
        assert normalize_text(once) == once

    @given(st.text())
    def test_no_surrounding_or_repeated_whitespace(self, text: str) -> None:
        result = normalize_text(text)
        assert result == result.strip()
        assert "  " not in result

    @given(st.text())
    def test_all_decimal_digits_are_ascii(self, text: str) -> None:
        result = normalize_text(text)
        assert all(char.isascii() for char in result if char.isdecimal())
