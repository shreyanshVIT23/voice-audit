"""Domain models: call transcripts in, audit results out.

All models are strict (no silent type coercion) and frozen (immutable once
built, so safe to share across threads/processes). The ingest path is
``Call.model_validate_json``: in JSON mode strict models still accept ISO-8601
datetimes and enum values, as documented by Pydantic.

Unknown fields: the *input* models (:class:`Call`, :class:`Turn`) ignore them,
so transcripts from another system that carry extra metadata (``agent_id``,
``confidence``...) are still audited instead of all being rejected. Every
field the auditor *uses* stays strictly typed. Everything else (results,
labels, policies) rejects unknown fields, because there an unknown field is
almost certainly a typo.
"""

from enum import StrEnum
from itertools import pairwise
from typing import Annotated, Final, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

MODEL_CONFIG: Final = ConfigDict(strict=True, frozen=True, extra="forbid")
INPUT_CONFIG: Final = ConfigDict(strict=True, frozen=True, extra="ignore")

#: Upper bounds that keep a single malicious payload from exhausting memory/CPU.
MAX_TURNS: Final = 5_000
MAX_TURN_CHARS: Final = 10_000
MAX_CALL_ID_CHARS: Final = 128

NonEmptyStr = Annotated[str, Field(min_length=1)]
NonNegativeInt = Annotated[int, Field(ge=0)]


class Speaker(StrEnum):
    """Who produced an utterance."""

    AGENT = "agent"
    CUSTOMER = "customer"


class Severity(StrEnum):
    """Policy severity. Use :attr:`rank` for ordering, not string comparison."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric rank: higher is more severe."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: Final[dict[Severity, int]] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Turn(BaseModel):
    """One utterance in a call, as produced by speech-to-text."""

    model_config = INPUT_CONFIG

    index: NonNegativeInt
    speaker: Speaker
    text: Annotated[str, Field(max_length=MAX_TURN_CHARS)]
    start_ms: NonNegativeInt
    end_ms: NonNegativeInt

    @model_validator(mode="after")
    def _check_times(self) -> Self:
        if self.end_ms < self.start_ms:
            msg = f"end_ms ({self.end_ms}) must be >= start_ms ({self.start_ms})"
            raise ValueError(msg)
        return self


class Call(BaseModel):
    """A complete call transcript plus the metadata policies need."""

    model_config = INPUT_CONFIG

    call_id: Annotated[str, Field(min_length=1, max_length=MAX_CALL_ID_CHARS)]
    started_at: AwareDatetime
    customer_on_dnc: bool = False
    turns: Annotated[tuple[Turn, ...], Field(max_length=MAX_TURNS)]

    @model_validator(mode="after")
    def _check_turn_order(self) -> Self:
        for position, turn in enumerate(self.turns):
            if turn.index != position:
                msg = f"turn at position {position} has index {turn.index}"
                raise ValueError(msg)
        for previous, current in pairwise(self.turns):
            if current.start_ms < previous.start_ms:
                msg = f"turn {current.index} starts before turn {previous.index}"
                raise ValueError(msg)
        return self

    @property
    def duration_ms(self) -> int:
        """Call duration: end of the last turn (0 for an empty call)."""
        return max((turn.end_ms for turn in self.turns), default=0)


class Violation(BaseModel):
    """A single policy breach found in a call."""

    model_config = MODEL_CONFIG

    policy_id: NonEmptyStr
    severity: Severity
    turn_index: NonNegativeInt | None
    evidence: NonEmptyStr
    message: NonEmptyStr


class GroundTruth(BaseModel):
    """Expected outcome for a labelled call, kept apart from the call itself.

    Labels never travel inside :class:`Call`, so detectors cannot see them.
    """

    model_config = MODEL_CONFIG

    call_id: NonEmptyStr
    expected: tuple[NonEmptyStr, ...]
    tags: tuple[NonEmptyStr, ...] = ()

    @model_validator(mode="after")
    def _check_canonical(self) -> Self:
        if list(self.expected) != sorted(set(self.expected)):
            msg = "expected policy ids must be unique and sorted"
            raise ValueError(msg)
        return self


class AuditResult(BaseModel):
    """The audit outcome for exactly one call."""

    model_config = MODEL_CONFIG

    call_id: NonEmptyStr
    violations: tuple[Violation, ...]

    @property
    def passed(self) -> bool:
        """True when the call breached no policy."""
        return not self.violations

    @property
    def max_severity(self) -> Severity | None:
        """The most severe violation, or ``None`` for a clean call."""
        return max(
            (violation.severity for violation in self.violations),
            key=lambda severity: severity.rank,
            default=None,
        )
