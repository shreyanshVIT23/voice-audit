"""CLI: ``voice-audit generate|compile|audit|demo|compare|schema``.

Exit codes: 0 success, 1 a violation at or above ``--fail-on`` was found,
2 unusable input (bad path, invalid policy file, invalid labels, or not a
single readable call).
"""

import json
import time
from collections.abc import Iterator
from contextlib import ExitStack
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, TextIO

import typer

from voice_audit.generator import GeneratorConfig, generate
from voice_audit.ingest import (
    IngestError,
    RawRecord,
    RecordError,
    jsonl_files,
    read_ground_truth,
    read_raw_calls,
    read_raw_stream,
    write_jsonl,
    write_jsonl_stream,
)
from voice_audit.metrics import RunCollector, RunSummary
from voice_audit.models import Call, GroundTruth, Severity
from voice_audit.policies import (
    PolicyLoadError,
    PolicySet,
    load_policies,
    policy_digest,
)
from voice_audit.report import render_comparison, render_html, render_text
from voice_audit.runner import (
    DEFAULT_CHUNKSIZE,
    Audited,
    audit_stream,
    default_workers,
    describe_environment,
)
from voice_audit.transcripts import ScriptError, compile_scripts

EXIT_OK: Final = 0
EXIT_VIOLATIONS: Final = 1
EXIT_USAGE: Final = 2
STDIO: Final = "-"

DEFAULT_POLICIES: Final = Path("policies")
DEFAULT_SAMPLE: Final = Path("data/sample")
DEFAULT_OUT: Final = Path("out")
CALLS_FILE: Final = "calls.jsonl"
LABELS_FILE: Final = "labels.jsonl"
RESULTS_FILE: Final = "results.jsonl"
SUMMARY_FILE: Final = "summary.json"
REPORT_FILE: Final = "report.html"

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Policy-as-code safety auditor for AI voice-agent call transcripts.",
)


class FailOn(StrEnum):
    """Severity threshold for a non-zero exit (CI / alerting gate)."""

    NEVER = "never"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=EXIT_USAGE)


#: Shown when the output directory exists but belongs to another user, the
#: common case being Docker on Linux: the image's user is uid 1000.
PERMISSION_HINT: Final = (
    "make it writable by the user running voice-audit; with Docker on Linux, "
    'run the container as yourself: docker run --user "$(id -u):$(id -g)" ...'
)


def _cannot_write(target: Path, exc: OSError) -> typer.Exit:
    """A one-line usage error for an unwritable output, instead of a traceback."""
    reason = exc.strerror or str(exc)
    hint = f"; {PERMISSION_HINT}" if isinstance(exc, PermissionError) else ""
    return _fail(f"cannot write {target}: {reason}{hint}")


def _write_text(target: Path, text: str) -> None:
    """Write a whole output file, or exit 2 with a clear message."""
    try:
        target.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise _cannot_write(target, exc) from exc


@app.command("generate")
def generate_command(
    count: Annotated[int, typer.Option(min=0, help="Number of calls.")] = 5_000,
    seed: Annotated[int, typer.Option(help="RNG seed (same seed, same data).")] = 7,
    out: Annotated[
        str, typer.Option(help="Output directory, or '-' for calls on stdout.")
    ] = str(DEFAULT_SAMPLE),
) -> None:
    """Generate labelled synthetic calls (calls.jsonl + labels.jsonl)."""
    pairs = generate(count, GeneratorConfig(seed=seed))
    if out == STDIO:
        stdout = typer.get_text_stream("stdout")
        write_jsonl_stream(stdout, (call for call, _ in pairs), flush=True)
        return
    directory = Path(out)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with (
            (directory / CALLS_FILE).open("w", encoding="utf-8", newline="\n") as calls,
            (directory / LABELS_FILE).open(
                "w", encoding="utf-8", newline="\n"
            ) as labels,
        ):
            for call, truth in pairs:
                write_jsonl_stream(calls, [call])
                write_jsonl_stream(labels, [truth])
    except OSError as exc:
        raise _cannot_write(directory, exc) from exc
    typer.echo(f"wrote {count} calls and labels to {directory}", err=True)


def _load_policies(path: Path) -> PolicySet:
    try:
        return load_policies(path)
    except PolicyLoadError as exc:
        raise _fail(str(exc)) from exc


@app.command("compile")
def compile_command(
    scripts: Annotated[
        Path, typer.Option("--scripts", "-s", help="Script .yaml file or directory.")
    ],
    calls_out: Annotated[Path, typer.Option(help="Where to write calls .jsonl.")],
    labels_out: Annotated[Path, typer.Option(help="Where to write labels .jsonl.")],
    policies: Annotated[
        Path, typer.Option(help="Policy pack used to validate expect ids.")
    ] = DEFAULT_POLICIES,
    tag: Annotated[
        list[str] | None, typer.Option(help="Extra tag added to every label.")
    ] = None,
) -> None:
    """Compile hand-written YAML call scripts into calls + labels JSONL."""
    policy_set = _load_policies(policies)
    known = frozenset(policy.id for policy in policy_set.policies)
    try:
        pairs = compile_scripts(scripts, known, tuple(tag or ()))
    except ScriptError as exc:
        raise _fail(str(exc)) from exc
    for target, records in (
        (calls_out, [call for call, _ in pairs]),
        (labels_out, [truth for _, truth in pairs]),
    ):
        try:
            write_jsonl(target, records)
        except OSError as exc:
            raise _cannot_write(target, exc) from exc
    typer.echo(f"compiled {len(pairs)} calls from {scripts}", err=True)


def _load_labels(path: Path | None) -> dict[str, GroundTruth] | None:
    if path is None:
        return None
    try:
        return read_ground_truth(path)
    except IngestError as exc:
        raise _fail(str(exc)) from exc


def _records(source: str) -> Iterator[RawRecord | RecordError]:
    """Raw lines: the runner parses them in the workers, in parallel."""
    if source == STDIO:
        return read_raw_stream(typer.get_binary_stream("stdin"))
    path = Path(source)
    try:
        jsonl_files(path)  # fail fast, before any worker starts
    except IngestError as exc:
        raise _fail(str(exc)) from exc
    return read_raw_calls(path)


def _breaches(summary: RunSummary, fail_on: FailOn) -> bool:
    if fail_on is FailOn.NEVER:
        return False
    threshold = Severity(fail_on.value).rank
    return any(
        count and Severity(name).rank >= threshold
        for name, count in summary.violations_by_severity.items()
    )


def run_audit(  # noqa: PLR0913 - mirrors the CLI options one to one
    source: str,
    *,
    policies_path: Path,
    out: str,
    labels_path: Path | None,
    workers: int | None,
    chunksize: int,
    fail_on: FailOn,
) -> int:
    """Shared body of ``audit`` and ``demo``; returns the exit code."""
    policies = _load_policies(policies_path)
    labels = _load_labels(labels_path)
    records = _records(source)
    streaming_in = source == STDIO
    worker_count = workers or (1 if streaming_in else default_workers())
    severities = {p.id: p.severity for p in policies.policies}
    collector = RunCollector(severities=severities, labels=labels)
    started = time.perf_counter()
    with ExitStack() as stack:
        sink: TextIO
        if out == STDIO:
            sink = typer.get_text_stream("stdout")
        else:
            results_path = Path(out) / RESULTS_FILE
            try:  # fail before auditing anything, not after
                results_path.parent.mkdir(parents=True, exist_ok=True)
                sink = stack.enter_context(
                    results_path.open("w", encoding="utf-8", newline="\n")
                )
            except OSError as exc:
                raise _cannot_write(results_path, exc) from exc
        for outcome in audit_stream(
            records, policies, workers=worker_count, chunksize=chunksize
        ):
            collector.add(outcome)
            if isinstance(outcome, Audited):
                write_jsonl_stream(sink, [outcome.result], flush=out == STDIO)
    summary = collector.summary(
        time.perf_counter() - started,
        describe_environment(worker_count),
        policy_digest=policy_digest(policies),
    )
    if out != STDIO:
        outputs = {
            Path(out) / SUMMARY_FILE: summary.model_dump_json(indent=2),
            Path(out) / REPORT_FILE: render_html(summary, severities),
        }
        for target, text in outputs.items():
            _write_text(target, text)
    typer.echo(render_text(summary), err=out == STDIO)
    if summary.calls_audited == 0 and summary.record_errors > 0:
        # Every record was rejected: almost certainly the wrong input format.
        # Exiting 0 here would let a broken pipeline look like a clean audit.
        typer.echo(
            f"error: none of {summary.record_errors} record(s) could be read as a "
            "call; run `voice-audit schema` to see the expected format",
            err=True,
        )
        return EXIT_USAGE
    return EXIT_VIOLATIONS if _breaches(summary, fail_on) else EXIT_OK


@app.command("compare")
def compare_command(
    summaries: Annotated[
        list[Path], typer.Argument(help="summary.json files from audit runs.")
    ],
) -> None:
    """Print a Markdown table comparing runs (e.g. one per worker count).

    Each run is named after the directory holding its summary.json.
    """
    runs: list[tuple[str, RunSummary]] = []
    for path in summaries:
        try:
            summary = RunSummary.model_validate_json(path.read_bytes())
        except (OSError, ValueError) as exc:  # ValidationError is a ValueError
            raise _fail(f"{path}: {exc}") from exc
        runs.append((path.parent.name, summary))
    typer.echo(render_comparison(runs))


@app.command("schema")
def schema_command() -> None:
    """Print the JSON Schema of one input line (a call transcript)."""
    typer.echo(json.dumps(Call.model_json_schema(), indent=2))


WorkersOption = Annotated[
    int | None,
    typer.Option(
        min=1, help="Worker processes (default: 1 for stdin, else min(4, CPUs))."
    ),
]
ChunkOption = Annotated[int, typer.Option(min=1, help="Calls per worker task.")]
FailOnOption = Annotated[
    FailOn, typer.Option(help="Exit 1 if any violation is at least this severe.")
]
PoliciesOption = Annotated[Path, typer.Option(help="Policy YAML file or directory.")]


@app.command("audit")
def audit_command(  # noqa: PLR0913, PLR0917 - Typer maps parameters to options
    input_path: Annotated[
        str,
        typer.Option(
            "--input",
            "-i",
            help="Calls .jsonl file, directory, or '-' to stream from stdin.",
        ),
    ],
    policies: PoliciesOption = DEFAULT_POLICIES,
    out: Annotated[
        str,
        typer.Option(help="Output directory, or '-' to stream results to stdout."),
    ] = str(DEFAULT_OUT),
    labels: Annotated[
        Path | None, typer.Option(help="Optional labels.jsonl for accuracy.")
    ] = None,
    workers: WorkersOption = None,
    chunksize: ChunkOption = DEFAULT_CHUNKSIZE,
    fail_on: FailOnOption = FailOn.NEVER,
) -> None:
    """Audit calls against the policy set."""
    raise typer.Exit(
        run_audit(
            input_path,
            policies_path=policies,
            out=out,
            labels_path=labels,
            workers=workers,
            chunksize=chunksize,
            fail_on=fail_on,
        )
    )


@app.command("demo")
def demo_command(
    data: Annotated[
        Path, typer.Option(help="Directory holding calls.jsonl and labels.jsonl.")
    ] = DEFAULT_SAMPLE,
    policies: PoliciesOption = DEFAULT_POLICIES,
    out: Annotated[Path, typer.Option(help="Output directory.")] = DEFAULT_OUT,
    workers: WorkersOption = None,
) -> None:
    """End-to-end run on the bundled sample data, scored against its labels."""
    raise typer.Exit(
        run_audit(
            str(data / CALLS_FILE),
            policies_path=policies,
            out=str(out),
            labels_path=data / LABELS_FILE,
            workers=workers,
            chunksize=DEFAULT_CHUNKSIZE,
            fail_on=FailOn.NEVER,
        )
    )
