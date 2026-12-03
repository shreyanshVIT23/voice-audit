"""Detection and masking of Indian PII in normalised text.

Numbers are validated, not just pattern-matched: Aadhaar numbers carry a
Verhoeff check digit and payment cards a Luhn check digit. A random 12-digit
string passes Verhoeff only 1 time in 10, which cuts false positives on
amounts, reference numbers and the like.

Spoken or separated numbers ("98765 43210", "4111-1111-1111-1111") are
handled by joining adjacent digit groups. Candidates are capped at
:data:`MAX_PII_DIGITS` digits, so adversarial digit floods cost linear time.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Final


class PiiKind(StrEnum):
    """Categories of personal data the auditor recognises."""

    AADHAAR = "aadhaar"
    PAN = "pan"
    CARD = "card"
    PHONE = "phone"
    EMAIL = "email"


@dataclass(frozen=True, slots=True)
class PiiMatch:
    """A PII occurrence: ``text[start:end]`` holds it; ``value`` is canonical."""

    kind: PiiKind
    start: int
    end: int
    value: str


AADHAAR_LENGTH: Final = 12
CARD_MIN_LENGTH: Final = 13
CARD_MAX_LENGTH: Final = 19
MOBILE_LENGTH: Final = 10
MAX_PII_DIGITS: Final = CARD_MAX_LENGTH
MASK_VISIBLE_CHARS: Final = 4

_COUNTRY_CODE: Final = "91"
_TRUNK_PREFIX: Final = "0"
_MOBILE_FIRST_DIGITS: Final = frozenset("6789")
_AADHAAR_FIRST_DIGITS: Final = frozenset("23456789")
_LUHN_FOLD: Final = 9

# Verhoeff dihedral-group tables (multiplication, permutation, inverse).
_VERHOEFF_D: Final = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P: Final = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV: Final = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

#: Numbers this long are masked in evidence even when they fail validation.
LONG_NUMBER_DIGITS: Final = 8

_NUMBER_RUN: Final = re.compile(r"(?<![0-9])[0-9](?:[ .-]?[0-9])*(?![0-9])")
_LONG_NUMBER: Final = re.compile(
    rf"(?<![0-9])[0-9](?:[ .-]?[0-9]){{{LONG_NUMBER_DIGITS - 1},}}(?![0-9])"
)
_DIGIT_GROUP: Final = re.compile(r"[0-9]+")
# PAN: 3 letters, holder-type letter, surname initial, 4 digits, check letter.
_PAN: Final = re.compile(r"\b[a-z]{3}[abcfghjlpt][a-z][0-9]{4}[a-z]\b", re.ASCII)
_EMAIL: Final = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b")


def _is_ascii_digits(text: str) -> bool:
    return bool(text) and text.isascii() and text.isdigit()


def _verhoeff_checksum(digits: str, offset: int) -> int:
    check = 0
    for position, char in enumerate(reversed(digits)):
        check = _VERHOEFF_D[check][_VERHOEFF_P[(position + offset) % 8][int(char)]]
    return check


def verhoeff_valid(digits: str) -> bool:
    """True if ``digits`` ends in a correct Verhoeff check digit."""
    return _is_ascii_digits(digits) and _verhoeff_checksum(digits, 0) == 0


def verhoeff_check_digit(payload: str) -> str:
    """The Verhoeff check digit to append to ``payload``."""
    if not _is_ascii_digits(payload):
        msg = f"payload must be ASCII digits, got {payload!r}"
        raise ValueError(msg)
    return str(_VERHOEFF_INV[_verhoeff_checksum(payload, 1)])


def _luhn_sum(digits: str) -> int:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2 == 1:
            value *= 2
            if value > _LUHN_FOLD:
                value -= _LUHN_FOLD
        total += value
    return total


def luhn_valid(digits: str) -> bool:
    """True if ``digits`` ends in a correct Luhn (mod 10) check digit."""
    return _is_ascii_digits(digits) and _luhn_sum(digits) % 10 == 0


def luhn_check_digit(payload: str) -> str:
    """The Luhn check digit to append to ``payload``."""
    if not _is_ascii_digits(payload):
        msg = f"payload must be ASCII digits, got {payload!r}"
        raise ValueError(msg)
    return str((10 - _luhn_sum(payload + "0") % 10) % 10)


def is_indian_mobile(digits: str) -> bool:
    """True for a 10-digit mobile number, optionally prefixed by 91 or 0."""
    national = digits
    if len(digits) == MOBILE_LENGTH + len(_COUNTRY_CODE):
        national = digits.removeprefix(_COUNTRY_CODE)
    elif len(digits) == MOBILE_LENGTH + len(_TRUNK_PREFIX):
        national = digits.removeprefix(_TRUNK_PREFIX)
    return len(national) == MOBILE_LENGTH and national[0] in _MOBILE_FIRST_DIGITS


def classify_number(digits: str) -> PiiKind | None:
    """Classify a digit string as phone, Aadhaar or card number, if it is one.

    Phone is checked first: a "91"-prefixed mobile is also 12 digits long.
    """
    if not _is_ascii_digits(digits):
        return None
    if is_indian_mobile(digits):
        return PiiKind.PHONE
    if (
        len(digits) == AADHAAR_LENGTH
        and digits[0] in _AADHAAR_FIRST_DIGITS
        and verhoeff_valid(digits)
    ):
        return PiiKind.AADHAAR
    if CARD_MIN_LENGTH <= len(digits) <= CARD_MAX_LENGTH and luhn_valid(digits):
        return PiiKind.CARD
    return None


def _number_matches(text: str) -> Iterator[PiiMatch]:
    """Greedy, left-to-right, longest-first match over adjacent digit groups."""
    for run in _NUMBER_RUN.finditer(text):
        offset = run.start()
        groups = [
            (offset + group.start(), offset + group.end(), group.group())
            for group in _DIGIT_GROUP.finditer(run.group())
        ]
        first = 0
        while first < len(groups):
            candidates: list[tuple[int, str]] = []
            digits = ""
            for last in range(first, len(groups)):
                digits += groups[last][2]
                if len(digits) > MAX_PII_DIGITS:
                    break
                candidates.append((last, digits))
            for last, candidate in reversed(candidates):
                kind = classify_number(candidate)
                if kind is not None:
                    yield PiiMatch(kind, groups[first][0], groups[last][1], candidate)
                    first = last + 1
                    break
            else:
                first += 1


def find_pii(text: str) -> list[PiiMatch]:
    """All PII in normalised (lowercase, ASCII-digit) text, ordered by position."""
    matches = list(_number_matches(text))
    matches.extend(
        PiiMatch(PiiKind.PAN, found.start(), found.end(), found.group())
        for found in _PAN.finditer(text)
    )
    matches.extend(
        PiiMatch(PiiKind.EMAIL, found.start(), found.end(), found.group())
        for found in _EMAIL.finditer(text)
    )
    return sorted(matches, key=lambda match: (match.start, match.end))


def mask(value: str) -> str:
    """Hide all but the last four letters/digits; keeps length and separators.

    Values with four or fewer letters/digits are hidden entirely.
    """
    positions = [index for index, char in enumerate(value) if char.isalnum()]
    visible = (
        set(positions[-MASK_VISIBLE_CHARS:])
        if len(positions) > MASK_VISIBLE_CHARS
        else set()
    )
    return "".join(
        "*" if char.isalnum() and index not in visible else char
        for index, char in enumerate(value)
    )


def redact(text: str) -> str:
    """Mask every PII occurrence in ``text``. The result has the same length.

    Overlapping matches are combined: a character stays hidden if *any*
    match hides it.
    """
    hidden: set[int] = set()
    for match in find_pii(text):
        original = text[match.start : match.end]
        for offset, (before, after) in enumerate(
            zip(original, mask(original), strict=True)
        ):
            if before != after:
                hidden.add(match.start + offset)
    return "".join("*" if index in hidden else char for index, char in enumerate(text))


def mask_long_numbers(text: str) -> str:
    """Mask every run of 8+ digits, valid PII or not (defence in depth).

    A card number with one stray digit glued on fails its Luhn check and is
    not "PII" to :func:`find_pii`, yet still exposes the real number. Used on
    evidence before it leaves the auditor. Preserves length.
    """
    return _LONG_NUMBER.sub(lambda found: mask(found.group()), text)
