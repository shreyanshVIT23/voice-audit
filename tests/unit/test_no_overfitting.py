"""Guards against the cheapest kind of overfitting: copying test text into rules.

A policy pattern that contains a whole evaluation phrase verbatim would score
perfectly on that phrase while generalising to nothing. These tests fail if
any phrase of four or more words from the generator pools, the dev set or
the held-out sets appears inside a policy regex.

Why four: three-word windows also hit the policies' own key terms ("one time
password", "lost my job", "remove my number", "o t p"). Those are the
vocabulary a rule must contain, not copied evaluation sentences. Four words is
the shortest window with no such hits, and still catches copied fragments.
"""

import re
from pathlib import Path

import pytest

from voice_audit import generator
from voice_audit.normalize import normalize_text
from voice_audit.policies import PolicySet
from voice_audit.transcripts import parse_script_document, script_files

REPO_ROOT = Path(__file__).resolve().parents[2]
MIN_WORDS = 4
_PLACEHOLDER = re.compile(r"\{[a-z0-9_]+\}")
_NON_WORD = re.compile(r"[^a-z0-9' ]+")


def phrases_of(text: str) -> set[str]:
    """Every run of MIN_WORDS+ consecutive words in ``text``, normalised."""
    words = _NON_WORD.sub(" ", normalize_text(_PLACEHOLDER.sub(" ", text))).split()
    return {
        " ".join(words[start : start + MIN_WORDS])
        for start in range(len(words) - MIN_WORDS + 1)
    }


def generator_phrases() -> set[str]:
    texts = [
        item
        for value in vars(generator).values()
        if isinstance(value, tuple)
        for item in value
        if isinstance(item, str) and " " in item
    ]
    return {phrase for text in texts for phrase in phrases_of(text)}


def script_phrases(directory: str) -> set[str]:
    found: set[str] = set()
    for file in script_files(REPO_ROOT / directory):
        document = parse_script_document(file.read_text(encoding="utf-8"), str(file))
        for call in document.calls:
            for turn in call.turns:
                for text in turn.values():
                    found |= phrases_of(text)
    return found


def pattern_sources(policies: PolicySet) -> list[tuple[str, str]]:
    sources: list[tuple[str, str]] = []
    for policy in policies.policies:
        for field in ("patterns", "required", "trigger", "forbidden"):
            sources.extend(
                (policy.id, pattern) for pattern in getattr(policy.detector, field, ())
            )
    return sources


def test_phrase_extraction() -> None:
    assert phrases_of("Please share the {value} OTP now!") == {
        "please share the otp",
        "share the otp now",
    }
    assert phrases_of("only three words") == set()


@pytest.mark.parametrize(
    "source",
    ["generator", "data/dev/src", "data/holdout/src"],
)
def test_no_evaluation_phrase_is_copied_into_a_pattern(
    default_policies: PolicySet, source: str
) -> None:
    phrases = generator_phrases() if source == "generator" else script_phrases(source)
    assert phrases, f"no phrases extracted from {source}"
    copied = [
        (policy_id, phrase)
        for policy_id, pattern in pattern_sources(default_policies)
        for phrase in phrases
        if phrase in pattern
    ]
    assert copied == []
