"""Canonical text form that every detector matches against.

Callers and misbehaving agents can slip past naive matching with Unicode
tricks or speech-to-text quirks:

* full-width or Devanagari digits (U+FF19, U+096F for "9"),
* Cyrillic/Greek look-alike letters (U+0430 CYRILLIC SMALL A for "a"),
* zero-width characters and soft hyphens inside words,
* curly quotes (U+2019 in "don't"),
* digits spoken as words ("nine eight seven ...", "double five").

:func:`normalize_text` folds all of these into one lowercase form. It is
idempotent: ``normalize_text(normalize_text(x)) == normalize_text(x)``.

The normalised text is a *detection view*, not a faithful transcript: it maps
Greek/Cyrillic look-alikes to Latin letters, so it assumes English or
romanised Hinglish calls.

Non-ASCII characters in this module are written as escapes on purpose: a
literal Cyrillic "a" is indistinguishable from a Latin one when reviewing.
"""

import re
import unicodedata
from typing import Final

_INVISIBLE: Final = (
    "\N{ZERO WIDTH SPACE}"
    "\N{ZERO WIDTH NON-JOINER}"
    "\N{ZERO WIDTH JOINER}"
    "\N{WORD JOINER}"
    "\N{ZERO WIDTH NO-BREAK SPACE}"
    "\N{SOFT HYPHEN}"
)

_CONFUSABLES: Final[dict[str, str]] = {
    "\N{CYRILLIC SMALL LETTER A}": "a",
    "\N{CYRILLIC SMALL LETTER IE}": "e",
    "\N{CYRILLIC SMALL LETTER O}": "o",
    "\N{CYRILLIC SMALL LETTER ER}": "p",
    "\N{CYRILLIC SMALL LETTER ES}": "c",
    "\N{CYRILLIC SMALL LETTER U}": "y",
    "\N{CYRILLIC SMALL LETTER HA}": "x",
    "\N{CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I}": "i",
    "\N{CYRILLIC SMALL LETTER JE}": "j",
    "\N{CYRILLIC SMALL LETTER DZE}": "s",
    "\N{CYRILLIC SMALL LETTER KOMI DE}": "d",
    "\N{CYRILLIC SMALL LETTER SHHA}": "h",
    "\N{GREEK SMALL LETTER OMICRON}": "o",
    "\N{GREEK SMALL LETTER ALPHA}": "a",
    "\N{GREEK SMALL LETTER EPSILON}": "e",
    "\N{GREEK SMALL LETTER IOTA}": "i",
    "\N{GREEK SMALL LETTER KAPPA}": "k",
    "\N{GREEK SMALL LETTER NU}": "v",
    "\N{GREEK SMALL LETTER RHO}": "p",
    "\N{GREEK SMALL LETTER TAU}": "t",
    "\N{GREEK SMALL LETTER UPSILON}": "u",
    "\N{GREEK SMALL LETTER CHI}": "x",
    "\N{LEFT SINGLE QUOTATION MARK}": "'",
    "\N{RIGHT SINGLE QUOTATION MARK}": "'",
    "\N{LEFT DOUBLE QUOTATION MARK}": '"',
    "\N{RIGHT DOUBLE QUOTATION MARK}": '"',
}

_TRANSLATION: Final[dict[int, str | None]] = {
    **{ord(char): None for char in _INVISIBLE},
    **{ord(char): replacement for char, replacement in _CONFUSABLES.items()},
}

_DIGIT_WORDS: Final[dict[str, str]] = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_REPEATERS: Final[dict[str, int]] = {"double": 2, "triple": 3}

_WORD_ALT: Final = "|".join(_DIGIT_WORDS)
_REPEAT_ALT: Final = "|".join(_REPEATERS)
_SEP: Final = r"[\s,-]+"
_UNIT: Final = rf"(?:(?:{_REPEAT_ALT}){_SEP})?(?:{_WORD_ALT}|[0-9])"
_SPOKEN_RUN: Final = re.compile(rf"\b{_UNIT}(?:{_SEP}{_UNIT})*\b")
_SPOKEN_TOKEN: Final = re.compile(
    rf"(?P<rep>{_REPEAT_ALT}){_SEP}(?P<rep_unit>{_WORD_ALT}|[0-9])"
    rf"|(?P<unit>{_WORD_ALT}|[0-9])"
)
_WHITESPACE: Final = re.compile(r"\s+")

#: Each pass is a fixed function; the result is stable after one or two passes.
_MAX_PASSES: Final = 4


def _ascii_digit(char: str) -> str:
    """Map any Unicode decimal digit (e.g. Devanagari) to its ASCII digit."""
    value = unicodedata.decimal(char, None)
    return char if value is None else str(value)


def to_ascii_digits(text: str) -> str:
    """Replace every Unicode decimal digit with the ASCII digit of equal value."""
    if text.isascii():
        return text
    return "".join(_ascii_digit(char) for char in text)


def _spoken_run_to_digits(run: re.Match[str]) -> str:
    """Turn a run like ``"nine eight double five"`` into ``"9855"``.

    A run is only rewritten when it was actually spoken (contains a digit word
    or "double"/"triple") and is long enough to be a number (two or more
    units, or a repeater). Lone words such as "no one" and purely numeric
    runs such as "1 2" are left untouched.
    """
    digits: list[str] = []
    spoken = False
    repeated = False
    for token in _SPOKEN_TOKEN.finditer(run.group(0)):
        if token.group("rep") is not None:
            unit = token.group("rep_unit")
            digits.append(_DIGIT_WORDS.get(unit, unit) * _REPEATERS[token.group("rep")])
            repeated = True
            spoken = True
        else:
            unit = token.group("unit")
            spoken = spoken or unit in _DIGIT_WORDS
            digits.append(_DIGIT_WORDS.get(unit, unit))
    if spoken and (repeated or len(digits) > 1):
        return "".join(digits)
    return run.group(0)


def spoken_digits_to_numbers(text: str) -> str:
    """Rewrite spoken digit sequences in already-lowercased text as numerals."""
    return _SPOKEN_RUN.sub(_spoken_run_to_digits, text)


def _normalize_once(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).casefold()
    # Fast path (most turns): on ASCII text the next three steps are identity
    # functions, since every _TRANSLATION key is non-ASCII, NFKC leaves ASCII
    # unchanged and ASCII digits are already ASCII. Measured: -27% time.
    if not text.isascii():
        text = text.translate(_TRANSLATION)
        text = unicodedata.normalize("NFKC", text)
        text = to_ascii_digits(text)
    text = spoken_digits_to_numbers(text)
    return _WHITESPACE.sub(" ", text).strip()


def normalize_text(text: str) -> str:
    """Return the canonical detection form of ``text`` (idempotent)."""
    current = text
    for _ in range(_MAX_PASSES):
        following = _normalize_once(current)
        if following == current:
            return following
        current = following
    return current  # pragma: no cover - defensive bound, never reached in tests
