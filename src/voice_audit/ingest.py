"""Streaming JSON Lines input/output.

One call per line, so a 100k-call day is processed in constant memory and a
single malformed record costs one :class:`RecordError`, not the whole batch.
Each line is validated with ``model_validate_json`` straight from bytes,
which Pydantic documents as faster than ``json.loads`` + ``model_validate``.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ValidationError

from voice_audit.models import Call, GroundTruth

JSONL_SUFFIX: Final = ".jsonl"
#: Larger records are rejected unparsed (bounded memory per record).
MAX_RECORD_BYTES: Final = 4 * 1024 * 1024


class IngestError(ValueError):
    """An input path is missing or unusable."""


@dataclass(frozen=True, slots=True)
class RecordError:
    """A line that could not be turned into a valid record."""

    source: str
    line: int
    error: str


def jsonl_files(path: Path) -> list[Path]:
    """``path`` itself, or every ``*.jsonl`` file in it (sorted, deterministic)."""
    if path.is_file():
        return [path]
    if path.is_dir():
        files = sorted(
            child
            for child in path.iterdir()
            if child.is_file() and child.suffix == JSONL_SUFFIX
        )
        if files:
            return files
        msg = f"{path}: no {JSONL_SUFFIX} files found"
        raise IngestError(msg)
    msg = f"{path}: no such file or directory"
    raise IngestError(msg)


def summarize_validation_error(exc: ValidationError) -> str:
    """A one-line description: first error location and message, plus a count."""
    first = exc.errors(include_url=False)[0]
    location = ".".join(str(part) for part in first["loc"]) or "<record>"
    extra = exc.error_count() - 1
    suffix = f" (+{extra} more)" if extra else ""
    return f"{location}: {first['msg']}{suffix}"


def _read_records[ModelT: BaseModel](
    path: Path, model: type[ModelT]
) -> Iterator[ModelT | RecordError]:
    for file in jsonl_files(path):
        with file.open("rb") as stream:
            for line_number, raw in enumerate(stream, start=1):
                if not raw.strip():
                    continue
                if len(raw) > MAX_RECORD_BYTES:
                    yield RecordError(
                        str(file),
                        line_number,
                        f"record exceeds {MAX_RECORD_BYTES} bytes",
                    )
                    continue
                try:
                    yield model.model_validate_json(raw)
                except ValidationError as exc:
                    yield RecordError(
                        str(file), line_number, summarize_validation_error(exc)
                    )


def read_calls(path: Path) -> Iterator[Call | RecordError]:
    """Stream calls from a ``.jsonl`` file or a directory of them."""
    return _read_records(path, Call)


def read_ground_truth(path: Path) -> dict[str, GroundTruth]:
    """Load labels keyed by call id. Any invalid or duplicate label is an error."""
    labels: dict[str, GroundTruth] = {}
    for record in _read_records(path, GroundTruth):
        if isinstance(record, RecordError):
            msg = f"{record.source}:{record.line}: {record.error}"
            raise IngestError(msg)
        if record.call_id in labels:
            msg = f"{path}: duplicate label for call id {record.call_id!r}"
            raise IngestError(msg)
        labels[record.call_id] = record
    return labels


def write_jsonl(path: Path, records: Iterable[BaseModel]) -> int:
    """Write one JSON document per line; return the number written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for record in records:
            stream.write(record.model_dump_json())
            stream.write("\n")
            count += 1
    return count
