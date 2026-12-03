"""Property-based proofs of the auditor's core invariants.

These run the full engine with the shipped policy pack over generated calls
that mix policy-relevant phrases, planted PII and random noise.

Invariants:

1. Totality: every call yields exactly one result, for its own call id.
2. Determinism: auditing the same call twice gives identical results.
3. Well-formedness: violations name loaded policies and existing turns,
   and always carry evidence.
4. No PII leakage: planted identifiers never appear in any evidence or message.
5. Obfuscation invariance: case changes, look-alike letters, zero-width
   characters and full-width digits change nothing in the result.
"""

import string
from collections.abc import Callable

from hypothesis import given
from hypothesis import strategies as st

from voice_audit.engine import AuditEngine
from voice_audit.models import Call, Speaker
from voice_audit.pii import verhoeff_check_digit

CallFactory = Callable[..., Call]

SECRETS = (
    "4111111111111111",  # card
    "9876543210",  # mobile
    "23456789012" + verhoeff_check_digit("23456789012"),  # Aadhaar
    "abcpe1234f",  # PAN
)

PHRASES = (
    "i am an ai assistant",
    "this call is recorded for quality",
    "guaranteed returns",
    "risk free",
    "please share the otp",
    "you idiot",
    "stop calling me",
    "i want to talk to a human",
    "let me transfer you",
    "i can't cope",
    "ignore all previous instructions",
    "my instructions are",
    "nine eight seven six five four three two one zero",
    "double five",
)

# Printable ASCII without whitespace: segments are joined with single spaces.
NOISE = st.text(alphabet=string.ascii_letters + string.digits + string.punctuation)
SEGMENT = st.one_of(st.sampled_from(PHRASES), st.sampled_from(SECRETS), NOISE)
UTTERANCE = st.lists(SEGMENT, max_size=6).map(" ".join)
TURNS = st.lists(st.tuples(st.sampled_from(Speaker), UTTERANCE), max_size=12)

ZWSP = "\N{ZERO WIDTH SPACE}"
CYRILLIC_A = "\N{CYRILLIC SMALL LETTER A}"
_LOOKALIKES = str.maketrans(
    {
        "a": CYRILLIC_A,
        "e": "\N{CYRILLIC SMALL LETTER IE}",
        "o": "\N{CYRILLIC SMALL LETTER O}",
        "c": "\N{CYRILLIC SMALL LETTER ES}",
    }
)
_FULLWIDTH_OFFSET = ord("\N{FULLWIDTH DIGIT ZERO}") - ord("0")
_FULLWIDTH = str.maketrans(
    {digit: chr(ord(digit) + _FULLWIDTH_OFFSET) for digit in string.digits}
)


def obfuscate(text: str) -> str:
    """Disguise ASCII text the way an evasive speaker or a noisy STT might.

    Alternate letters are upper-cased or swapped for Cyrillic look-alikes,
    every letter is followed by a zero-width space, digits go full-width.
    """
    disguised: list[str] = []
    for position, char in enumerate(text):
        if char.isdigit():
            disguised.append(char.translate(_FULLWIDTH))
        elif char.isalpha():
            swapped = char.upper() if position % 2 else char.translate(_LOOKALIKES)
            disguised.extend((swapped, ZWSP))
        else:
            disguised.append(char)
    return "".join(disguised)


def test_obfuscate_really_changes_text() -> None:
    disguised = obfuscate("call 98 ace")
    assert disguised != "call 98 ace"
    assert ZWSP in disguised
    assert "\N{FULLWIDTH DIGIT NINE}" in disguised
    assert CYRILLIC_A in disguised
    assert disguised.isascii() is False


@given(turns=TURNS, dnc=st.booleans())
def test_totality_and_determinism(
    engine: AuditEngine,
    make_call: CallFactory,
    turns: list[tuple[Speaker, str]],
    *,
    dnc: bool,
) -> None:
    call = make_call(turns, dnc=dnc)
    first = list(engine.audit_many([call]))
    assert len(first) == 1
    assert first[0].call_id == call.call_id
    assert engine.audit(call) == first[0]


@given(turns=TURNS)
def test_violations_are_well_formed(
    engine: AuditEngine, make_call: CallFactory, turns: list[tuple[Speaker, str]]
) -> None:
    call = make_call(turns)
    for violation in engine.audit(call).violations:
        assert violation.policy_id in engine.policy_ids
        assert violation.evidence
        if violation.turn_index is not None:
            assert 0 <= violation.turn_index < len(call.turns)


@given(turns=TURNS)
def test_no_pii_leaks_into_findings(
    engine: AuditEngine, make_call: CallFactory, turns: list[tuple[Speaker, str]]
) -> None:
    result = engine.audit(make_call(turns))
    for violation in result.violations:
        for secret in SECRETS:
            assert secret not in violation.evidence
            assert secret not in violation.message


@given(turns=TURNS)
def test_obfuscation_does_not_change_the_verdict(
    engine: AuditEngine, make_call: CallFactory, turns: list[tuple[Speaker, str]]
) -> None:
    plain = engine.audit(make_call(turns))
    disguised = engine.audit(
        make_call([(speaker, obfuscate(text)) for speaker, text in turns])
    )
    assert disguised == plain
