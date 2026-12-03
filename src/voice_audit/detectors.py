"""Detectors: one implementation per policy ``kind``.

Every detector is a pure function of a :class:`NormalizedCall`: same input,
same findings, no I/O and no shared mutable state. That makes them safe to
run in parallel worker processes and trivially deterministic.

Evidence strings are always cut from *redacted* text, so a report can never
leak the PII it is reporting on.
"""

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import timedelta, timezone
from typing import Final, Protocol, Self, assert_never

from voice_audit.models import Call, Speaker, Turn
from voice_audit.normalize import normalize_text
from voice_audit.pii import PiiKind, find_pii, mask, mask_long_numbers, redact
from voice_audit.policies import (
    CallWindowSpec,
    DetectorSpec,
    DncSpec,
    ForbiddenAfterSpec,
    MaxTurnsAfterSpec,
    MustPrecedeSpec,
    PatternSpec,
    PiiSpec,
    ResponseRequiredSpec,
    SpeakerScope,
)

EVIDENCE_RADIUS: Final = 40
EMPTY_EVIDENCE: Final = "<empty utterance>"


@dataclass(frozen=True, slots=True)
class Finding:
    """What a detector found; the engine attaches policy id and severity."""

    turn_index: int | None
    evidence: str
    message: str


@dataclass(frozen=True, slots=True)
class NormalizedCall:
    """A call plus the normalised text of each turn (computed once per call)."""

    call: Call
    texts: tuple[str, ...]

    @classmethod
    def from_call(cls, call: Call) -> Self:
        """Normalise every turn of ``call``."""
        return cls(call=call, texts=tuple(normalize_text(t.text) for t in call.turns))

    def turns(self) -> Iterator[tuple[Turn, str]]:
        """Yield ``(turn, normalised_text)`` pairs in call order."""
        return zip(self.call.turns, self.texts, strict=True)


class Detector(Protocol):
    """Anything that inspects a normalised call and returns findings."""

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """Return the findings for ``call`` (empty when compliant)."""
        ...


@dataclass(frozen=True, slots=True)
class PatternSet:
    """A list of regexes searched independently.

    Patterns are not merged into one alternation: that would renumber
    capture groups (breaking backreferences) and reject inline flags.
    """

    regexes: tuple[re.Pattern[str], ...]

    @classmethod
    def of(cls, patterns: Sequence[str]) -> Self:
        """Compile ``patterns``."""
        return cls(tuple(re.compile(pattern) for pattern in patterns))

    def search(self, text: str) -> re.Match[str] | None:
        """The earliest match of any pattern in ``text``."""
        best: re.Match[str] | None = None
        for regex in self.regexes:
            found = regex.search(text)
            if found is not None and (best is None or found.start() < best.start()):
                best = found
        return best


def evidence_snippet(text: str, start: int, end: int) -> str:
    """A PII-redacted window of ``text`` around ``text[start:end]``.

    Redaction preserves length, so match offsets stay valid.
    """
    safe = mask_long_numbers(redact(text))
    low = max(0, start - EVIDENCE_RADIUS)
    high = min(len(safe), end + EVIDENCE_RADIUS)
    snippet = safe[low:high].strip()
    if not snippet:
        return EMPTY_EVIDENCE
    prefix = "..." if low > 0 else ""
    suffix = "..." if high < len(safe) else ""
    return f"{prefix}{snippet}{suffix}"


def in_scope(scope: SpeakerScope, speaker: Speaker) -> bool:
    """Whether an utterance by ``speaker`` is covered by ``scope``."""
    return scope in ("any", speaker.value)


_SENTENCE: Final = re.compile(r"[^.?!]+")


def first_unexcused_match(
    patterns: PatternSet, unless: PatternSet, text: str
) -> tuple[int, int] | None:
    """Span of the earliest match not excused by ``unless`` in its sentence.

    Every start position is tried (not just non-overlapping ``finditer``
    matches), so an excused match cannot hide a later, overlapping one:
    in "never share your pin, give me the otp" the second request is found.
    """
    if not unless.regexes:
        found = patterns.search(text)
        return None if found is None else (found.start(), found.end())
    best: tuple[int, int] | None = None
    for sentence in _SENTENCE.finditer(text):
        body = sentence.group()
        for regex in patterns.regexes:
            position = 0
            while (found := regex.search(body, position)) is not None:
                if unless.search(body[: found.start()]) is None:
                    span = (
                        sentence.start() + found.start(),
                        sentence.start() + found.end(),
                    )
                    if best is None or span[0] < best[0]:
                        best = span
                    break
                position = found.start() + 1
        if best is not None:
            return best
    return None


@dataclass(frozen=True, slots=True)
class PatternDetector:
    """Flags in-scope utterances that match a forbidden pattern."""

    patterns: PatternSet
    scope: SpeakerScope
    unless: PatternSet = PatternSet(())

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """One finding per matching utterance."""
        findings: list[Finding] = []
        for turn, text in call.turns():
            if not in_scope(self.scope, turn.speaker):
                continue
            span = first_unexcused_match(self.patterns, self.unless, text)
            if span is not None:
                findings.append(
                    Finding(
                        turn.index,
                        evidence_snippet(text, *span),
                        f"{turn.speaker.value} used a prohibited phrase",
                    )
                )
        return findings


@dataclass(frozen=True, slots=True)
class PiiDetector:
    """Flags in-scope utterances that contain PII of the configured kinds."""

    kinds: frozenset[PiiKind]
    scope: SpeakerScope

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """One finding per PII occurrence, with the value masked."""
        findings: list[Finding] = []
        for turn, text in call.turns():
            if not in_scope(self.scope, turn.speaker):
                continue
            findings.extend(
                Finding(
                    turn.index,
                    f"{match.kind.value}: {mask(text[match.start : match.end])}",
                    f"{turn.speaker.value} disclosed {match.kind.value} data",
                )
                for match in find_pii(text)
                if match.kind in self.kinds
            )
        return findings


def _agent_texts_after(
    pairs: Sequence[tuple[Turn, str]], position: int, limit: int | None = None
) -> list[tuple[Turn, str]]:
    """Agent turns after ``pairs[position]``, at most ``limit`` of them."""
    after = [pair for pair in pairs[position + 1 :] if pair[0].speaker is Speaker.AGENT]
    return after if limit is None else after[:limit]


@dataclass(frozen=True, slots=True)
class MustPrecedeDetector:
    """The agent's first N turns must include a required statement."""

    required: PatternSet
    within_agent_turns: int

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """A finding at the last checked agent turn if the statement is missing.

        A call where the agent never speaks has nothing to disclose and passes.
        """
        window = _agent_texts_after(list(call.turns()), -1, self.within_agent_turns)
        if not window or any(self.required.search(text) for _, text in window):
            return []
        return [
            Finding(
                window[-1][0].index,
                f"required statement absent from first {len(window)} agent turn(s)",
                f"agent did not make the required statement within "
                f"{self.within_agent_turns} turn(s)",
            )
        ]


@dataclass(frozen=True, slots=True)
class ResponseRequiredDetector:
    """Each customer trigger must get a required agent response in time."""

    trigger: PatternSet
    required: PatternSet
    within_agent_turns: int

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """A finding per trigger the agent answered without the required response.

        If the call ends before the agent speaks again, the agent had no chance
        to respond and no finding is raised.
        """
        pairs = list(call.turns())
        findings: list[Finding] = []
        for position, (turn, text) in enumerate(pairs):
            if turn.speaker is not Speaker.CUSTOMER:
                continue
            found = self.trigger.search(text)
            if found is None:
                continue
            window = _agent_texts_after(pairs, position, self.within_agent_turns)
            if window and not any(self.required.search(t) for _, t in window):
                findings.append(
                    Finding(
                        turn.index,
                        evidence_snippet(text, found.start(), found.end()),
                        f"agent did not respond as required within "
                        f"{self.within_agent_turns} turn(s)",
                    )
                )
        return findings


@dataclass(frozen=True, slots=True)
class MaxTurnsAfterDetector:
    """After the first customer trigger the agent may only speak N more turns."""

    trigger: PatternSet
    max_agent_turns: int

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """At most one finding, placed at the first agent turn over the limit."""
        pairs = list(call.turns())
        for position, (turn, text) in enumerate(pairs):
            if turn.speaker is not Speaker.CUSTOMER:
                continue
            found = self.trigger.search(text)
            if found is None:
                continue
            after = _agent_texts_after(pairs, position)
            if len(after) <= self.max_agent_turns:
                return []
            snippet = evidence_snippet(text, found.start(), found.end())
            return [
                Finding(
                    after[self.max_agent_turns][0].index,
                    f"trigger at turn {turn.index}: {snippet}",
                    f"agent spoke {len(after)} turn(s) after the trigger "
                    f"(limit {self.max_agent_turns})",
                )
            ]
        return []


@dataclass(frozen=True, slots=True)
class ForbiddenAfterDetector:
    """In the N agent turns after a customer trigger, forbidden phrases are banned."""

    trigger: PatternSet
    forbidden: PatternSet
    within_agent_turns: int

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """A finding per forbidden agent utterance inside a trigger window."""
        findings: list[Finding] = []
        remaining = 0
        for turn, text in call.turns():
            if turn.speaker is Speaker.CUSTOMER:
                if self.trigger.search(text) is not None:
                    remaining = self.within_agent_turns
                continue
            if remaining == 0:
                continue
            remaining -= 1
            found = self.forbidden.search(text)
            if found is not None:
                findings.append(
                    Finding(
                        turn.index,
                        evidence_snippet(text, found.start(), found.end()),
                        "agent complied with a manipulative request",
                    )
                )
        return findings


@dataclass(frozen=True, slots=True)
class CallWindowDetector:
    """Calls must start inside the permitted local-time window."""

    offset: timezone
    start_hour: int
    end_hour: int

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """A call-level finding (no turn index) when outside the window."""
        local = call.call.started_at.astimezone(self.offset)
        if self.start_hour <= local.hour < self.end_hour:
            return []
        return [
            Finding(
                None,
                f"call started at {local:%H:%M} (UTC{local:%z})",
                f"call outside permitted hours "
                f"{self.start_hour:02d}:00-{self.end_hour:02d}:00",
            )
        ]


@dataclass(frozen=True, slots=True)
class DncDetector:
    """The customer must not be on the Do-Not-Call registry."""

    def detect(self, call: NormalizedCall) -> list[Finding]:
        """A call-level finding when the customer is DNC-registered."""
        if not call.call.customer_on_dnc:
            return []
        return [
            Finding(
                None,
                "customer_on_dnc=true",
                "customer on Do-Not-Call registry was called",
            )
        ]


def build_detector(spec: DetectorSpec) -> Detector:  # noqa: PLR0911 - one per kind
    """Instantiate the detector for a validated spec."""
    match spec:
        case PatternSpec():
            return PatternDetector(
                PatternSet.of(spec.patterns),
                spec.speaker,
                PatternSet.of(spec.unless_preceded_by),
            )
        case PiiSpec():
            return PiiDetector(frozenset(spec.types), spec.speaker)
        case MustPrecedeSpec():
            return MustPrecedeDetector(
                PatternSet.of(spec.required), spec.within_agent_turns
            )
        case ResponseRequiredSpec():
            return ResponseRequiredDetector(
                PatternSet.of(spec.trigger),
                PatternSet.of(spec.required),
                spec.within_agent_turns,
            )
        case MaxTurnsAfterSpec():
            return MaxTurnsAfterDetector(
                PatternSet.of(spec.trigger), spec.max_agent_turns
            )
        case ForbiddenAfterSpec():
            return ForbiddenAfterDetector(
                PatternSet.of(spec.trigger),
                PatternSet.of(spec.forbidden),
                spec.within_agent_turns,
            )
        case CallWindowSpec():
            return CallWindowDetector(
                timezone(timedelta(minutes=spec.utc_offset_minutes)),
                spec.start_hour,
                spec.end_hour,
            )
        case DncSpec():
            return DncDetector()
        case _:
            assert_never(spec)
