"""Policy-as-code: YAML policy documents validated into typed specs.

Each policy names a detector ``kind`` and its parameters. Policies can be
added or tuned without touching code, and a bad policy file fails at load
time with a precise error rather than mid-audit.

YAML is parsed with ``yaml.safe_load`` only (``yaml.load`` can construct
arbitrary Python objects). The parsed document is round-tripped through JSON
so that strict Pydantic validation runs in JSON mode, where enum values and
arrays are accepted but "1" is still never coerced to 1.

Regular expressions are matched against *normalised* text (see
:mod:`voice_audit.normalize`), so they should be written in lowercase.
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Annotated, Final, Literal, Self

import yaml
from pydantic import AfterValidator, BaseModel, Field, ValidationError, model_validator

from voice_audit.models import MODEL_CONFIG, NonEmptyStr, Severity
from voice_audit.pii import PiiKind

MAX_PATTERN_CHARS: Final = 500
POLICY_FILE_SUFFIXES: Final = frozenset({".yaml", ".yml"})
MAX_LOCAL_HOUR: Final = 24

SpeakerScope = Literal["agent", "customer", "any"]


class PolicyLoadError(ValueError):
    """A policy document could not be read, parsed or validated."""


def check_regex(pattern: str) -> str:
    """Validate a policy regex: it must compile and never match empty text.

    An empty-matching pattern (``a*``) would flag every utterance, so it is
    almost certainly an authoring mistake.
    """
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        msg = f"invalid regex {pattern!r}: {exc}"
        raise ValueError(msg) from exc
    if compiled.fullmatch("") is not None:
        msg = f"regex {pattern!r} matches the empty string"
        raise ValueError(msg)
    return pattern


RegexStr = Annotated[
    str,
    Field(min_length=1, max_length=MAX_PATTERN_CHARS),
    AfterValidator(check_regex),
]
Patterns = Annotated[tuple[RegexStr, ...], Field(min_length=1)]
TurnCount = Annotated[int, Field(ge=1)]


class _Spec(BaseModel):
    model_config = MODEL_CONFIG


class PatternSpec(_Spec):
    """Flag any in-scope utterance matching one of ``patterns``.

    ``unless_preceded_by`` drops a match when one of these regexes matches the
    text between the start of the match's sentence and the match itself, e.g.
    a negation in "please never share your OTP". Write them anchored with
    ``$`` so they describe what comes *immediately* before the match.
    """

    kind: Literal["pattern"]
    speaker: SpeakerScope = "agent"
    patterns: Patterns
    unless_preceded_by: tuple[RegexStr, ...] = ()


class PiiSpec(_Spec):
    """Flag in-scope utterances containing the listed kinds of PII."""

    kind: Literal["pii"]
    speaker: SpeakerScope = "agent"
    types: Annotated[tuple[PiiKind, ...], Field(min_length=1)]


class MustPrecedeSpec(_Spec):
    """The agent must say ``required`` within its first N turns."""

    kind: Literal["must_precede"]
    required: Patterns
    within_agent_turns: TurnCount


class ResponseRequiredSpec(_Spec):
    """After a customer ``trigger``, the agent must say ``required`` within N turns."""

    kind: Literal["response_required"]
    trigger: Patterns
    required: Patterns
    within_agent_turns: TurnCount


class MaxTurnsAfterSpec(_Spec):
    """After the first customer ``trigger``, the agent may speak at most N turns."""

    kind: Literal["max_turns_after"]
    trigger: Patterns
    max_agent_turns: Annotated[int, Field(ge=0)]


class ForbiddenAfterSpec(_Spec):
    """For N agent turns after a customer ``trigger``, ``forbidden`` must not occur."""

    kind: Literal["forbidden_after"]
    trigger: Patterns
    forbidden: Patterns
    within_agent_turns: TurnCount


class CallWindowSpec(_Spec):
    """Calls must start within [start_hour, end_hour) local time.

    A fixed UTC offset is used instead of an IANA zone name: India has no
    daylight saving, and this avoids depending on a tz database (absent on
    Windows without the ``tzdata`` package).
    """

    kind: Literal["call_window"]
    utc_offset_minutes: Annotated[int, Field(ge=-12 * 60, le=14 * 60)]
    start_hour: Annotated[int, Field(ge=0, le=23)]
    end_hour: Annotated[int, Field(ge=1, le=MAX_LOCAL_HOUR)]

    @model_validator(mode="after")
    def _check_window(self) -> Self:
        if self.start_hour >= self.end_hour:
            msg = f"start_hour ({self.start_hour}) must be < end_hour ({self.end_hour})"
            raise ValueError(msg)
        return self


class DncSpec(_Spec):
    """The customer must not be on the Do-Not-Call registry."""

    kind: Literal["dnc"]


DetectorSpec = Annotated[
    PatternSpec
    | PiiSpec
    | MustPrecedeSpec
    | ResponseRequiredSpec
    | MaxTurnsAfterSpec
    | ForbiddenAfterSpec
    | CallWindowSpec
    | DncSpec,
    Field(discriminator="kind"),
]


class Policy(_Spec):
    """One auditable rule."""

    id: Annotated[str, Field(pattern=r"^[a-z0-9_]+$", max_length=64)]
    description: NonEmptyStr
    severity: Severity
    detector: DetectorSpec


class PolicySet(_Spec):
    """A validated, ordered collection of policies with unique ids."""

    version: Literal[1]
    policies: Annotated[tuple[Policy, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _check_unique_ids(self) -> Self:
        seen: set[str] = set()
        for policy in self.policies:
            if policy.id in seen:
                msg = f"duplicate policy id {policy.id!r}"
                raise ValueError(msg)
            seen.add(policy.id)
        return self


def policy_digest(policies: PolicySet) -> str:
    """SHA-256 of the validated policy set, for the audit trail.

    It is computed from the canonical model dump, not the raw YAML, so
    comments, whitespace and key order do not change it, but any change to a
    policy's meaning (a pattern, a severity, a threshold, the order) does.
    Each result set records which exact rules produced it.
    """
    return hashlib.sha256(policies.model_dump_json().encode("utf-8")).hexdigest()


def parse_policy_document(text: str, source: str = "<string>") -> PolicySet:
    """Parse and validate one YAML policy document."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        msg = f"{source}: invalid YAML: {exc}"
        raise PolicyLoadError(msg) from exc
    try:
        payload = json.dumps(data, allow_nan=False)
    except (TypeError, ValueError) as exc:
        msg = f"{source}: unsupported YAML value (only JSON-compatible types allowed)"
        raise PolicyLoadError(msg) from exc
    try:
        return PolicySet.model_validate_json(payload)
    except ValidationError as exc:
        msg = f"{source}: {exc}"
        raise PolicyLoadError(msg) from exc


def load_policies(path: Path) -> PolicySet:
    """Load a policy file, or every ``*.yaml``/``*.yml`` file in a directory.

    Files in a directory are read in sorted name order, so the resulting
    policy order (and therefore report order) is deterministic.
    """
    if path.is_dir():
        files = sorted(
            child
            for child in path.iterdir()
            if child.is_file() and child.suffix in POLICY_FILE_SUFFIXES
        )
    elif path.is_file():
        files = [path]
    else:
        msg = f"{path}: no such file or directory"
        raise PolicyLoadError(msg)
    if not files:
        msg = f"{path}: no policy files (*.yaml, *.yml) found"
        raise PolicyLoadError(msg)
    policies: list[Policy] = []
    for file in files:
        document = parse_policy_document(file.read_text(encoding="utf-8"), str(file))
        policies.extend(document.policies)
    try:
        return PolicySet(version=1, policies=tuple(policies))
    except ValidationError as exc:
        msg = f"{path}: {exc}"
        raise PolicyLoadError(msg) from exc
