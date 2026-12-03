"""Hand-writable call scripts: YAML in, ``Call`` + ``GroundTruth`` out.

Raw JSONL needs turn indices and millisecond timings, which makes it easy to
get wrong by hand. A script states only what a human knows: who said what, and
which policies the call breaks. Timings are derived from text length.

    version: 1
    calls:
      - id: hold-001
        started_at: "2026-12-04T11:00:00+05:30"   # optional, quoted
        dnc: false                                 # optional
        expect: [credential_solicitation]          # [] for a clean call
        tags: [hinglish]                           # optional
        turns:
          - agent: "Namaste, main ek AI assistant hoon."
          - customer: "Haan boliye."

Labels (``expect``) are validated against the policy ids, so a typo fails at
compile time instead of silently scoring as a miss.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Annotated, Final, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from voice_audit.models import Call, GroundTruth, Speaker, Turn

SCRIPT_SUFFIXES: Final = frozenset({".yaml", ".yml"})
DEFAULT_STARTED_AT: Final = "2026-12-04T11:00:00+05:30"
#: About 15 characters per second of speech, with a floor and a gap between turns.
MS_PER_CHAR: Final = 65
MIN_TURN_MS: Final = 600
TURN_GAP_MS: Final = 300

_SCRIPT_CONFIG: Final = ConfigDict(strict=True, frozen=True, extra="forbid")


class ScriptError(ValueError):
    """A script file is missing, unparsable or invalid."""


class ScriptCall(BaseModel):
    """One scripted call as written by a human."""

    model_config = _SCRIPT_CONFIG

    id: Annotated[str, Field(min_length=1, max_length=128)]
    started_at: str = DEFAULT_STARTED_AT
    dnc: bool = False
    expect: tuple[Annotated[str, Field(min_length=1)], ...]
    tags: tuple[Annotated[str, Field(min_length=1)], ...] = ()
    turns: tuple[Annotated[dict[Speaker, str], Field(min_length=1, max_length=1)], ...]


class ScriptDocument(BaseModel):
    """A versioned list of scripted calls with unique ids."""

    model_config = _SCRIPT_CONFIG

    version: Literal[1]
    calls: tuple[ScriptCall, ...]

    @model_validator(mode="after")
    def _check_unique_ids(self) -> Self:
        seen: set[str] = set()
        for call in self.calls:
            if call.id in seen:
                msg = f"duplicate call id {call.id!r}"
                raise ValueError(msg)
            seen.add(call.id)
        return self


def _json_default(value: object) -> str:
    # YAML turns an unquoted timestamp into a datetime; keep it as text so the
    # Call model (not YAML) decides whether it is valid and timezone-aware.
    if isinstance(value, datetime):
        return value.isoformat()
    msg = f"unsupported YAML value of type {type(value).__name__}"
    raise TypeError(msg)


def parse_script_document(text: str, source: str = "<string>") -> ScriptDocument:
    """Parse and validate one YAML script document."""
    try:
        data = yaml.safe_load(text)
        payload = json.dumps(data, allow_nan=False, default=_json_default)
        return ScriptDocument.model_validate_json(payload)
    except yaml.YAMLError as exc:
        msg = f"{source}: invalid YAML: {exc}"
        raise ScriptError(msg) from exc
    except (TypeError, ValueError) as exc:  # ValidationError is a ValueError
        msg = f"{source}: {exc}"
        raise ScriptError(msg) from exc


def to_call(
    script: ScriptCall, extra_tags: tuple[str, ...] = ()
) -> tuple[Call, GroundTruth]:
    """Turn one script into a call (with derived timings) and its label."""
    turns: list[Turn] = []
    clock = 0
    for index, utterance in enumerate(script.turns):
        ((speaker, text),) = utterance.items()
        duration = max(MIN_TURN_MS, MS_PER_CHAR * len(text))
        turns.append(
            Turn(
                index=index,
                speaker=speaker,
                text=text,
                start_ms=clock,
                end_ms=clock + duration,
            )
        )
        clock += duration + TURN_GAP_MS
    call = Call.model_validate_json(
        json.dumps(
            {
                "call_id": script.id,
                "started_at": script.started_at,
                "customer_on_dnc": script.dnc,
                "turns": [turn.model_dump(mode="json") for turn in turns],
            }
        )
    )
    truth = GroundTruth(
        call_id=script.id,
        expected=tuple(sorted(set(script.expect))),
        tags=tuple(dict.fromkeys((*script.tags, *extra_tags))),
    )
    return call, truth


def script_files(path: Path) -> list[Path]:
    """``path`` itself, or every ``*.yaml``/``*.yml`` file in it (sorted)."""
    if path.is_file():
        return [path]
    if path.is_dir():
        files = sorted(
            child
            for child in path.iterdir()
            if child.is_file() and child.suffix in SCRIPT_SUFFIXES
        )
        if files:
            return files
        msg = f"{path}: no script files (*.yaml, *.yml) found"
        raise ScriptError(msg)
    msg = f"{path}: no such file or directory"
    raise ScriptError(msg)


def compile_scripts(
    path: Path,
    known_policies: frozenset[str],
    extra_tags: tuple[str, ...] = (),
) -> list[tuple[Call, GroundTruth]]:
    """Compile every script under ``path``; all problems are fatal and located."""
    compiled: list[tuple[Call, GroundTruth]] = []
    seen: set[str] = set()
    for file in script_files(path):
        document = parse_script_document(file.read_text(encoding="utf-8"), str(file))
        for script in document.calls:
            where = f"{file}: call {script.id!r}"
            if script.id in seen:
                msg = f"{where}: duplicate call id across files"
                raise ScriptError(msg)
            seen.add(script.id)
            unknown = sorted(set(script.expect) - known_policies)
            if unknown:
                msg = f"{where}: unknown policy id(s) in expect: {', '.join(unknown)}"
                raise ScriptError(msg)
            try:
                compiled.append(to_call(script, extra_tags))
            except ValidationError as exc:
                msg = f"{where}: {exc}"
                raise ScriptError(msg) from exc
    return compiled
