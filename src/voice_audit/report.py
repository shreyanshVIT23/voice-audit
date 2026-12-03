"""Human-readable renderings of a :class:`~voice_audit.metrics.RunSummary`.

Both the terminal text and the HTML page are rendered from the same summary
model, so they always agree. The HTML uses Jinja2 with autoescaping on (call
ids and evidence come from untrusted transcripts) and ``StrictUndefined`` (a
missing variable is a bug and fails loudly, rather than rendering as blank).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from functools import cache

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from voice_audit.metrics import (
    SAMPLES_PER_POLICY,
    LatencyStats,
    RunSummary,
    Score,
)
from voice_audit.models import Severity


def _ratio(value: float | None) -> str:
    return "  n/a" if value is None else f"{value:5.3f}"


def _latency(label: str, stats: LatencyStats) -> str:
    return (
        f"  {label:<11} p50 {stats.p50_ms:7.3f}  p95 {stats.p95_ms:7.3f}  "
        f"p99 {stats.p99_ms:7.3f}  max {stats.max_ms:8.3f}  (ms/call)"
    )


def _score_row(score: Score) -> str:
    return (
        f"  {score.name:<34}{score.tp:>6}{score.fp:>6}{score.fn:>6}"
        f"   {_ratio(score.precision)}  {_ratio(score.recall)}  {_ratio(score.f1)}"
    )


def flagged_share(summary: RunSummary) -> float:
    """Fraction of audited calls with at least one violation (0 when empty)."""
    if not summary.calls_audited:
        return 0.0
    return summary.calls_with_violations / summary.calls_audited


def render_text(summary: RunSummary) -> str:
    """A compact multi-line report for the terminal."""
    env = summary.environment
    lines = [
        f"voice-audit: {summary.calls_audited} calls audited in "
        f"{summary.wall_seconds:.2f} s "
        f"({summary.throughput_calls_per_s:,.0f} calls/s, "
        f"{env.get('workers', '?')} worker(s))",
        f"  record errors: {summary.record_errors}   "
        f"duplicate call ids: {summary.duplicate_call_ids}",
        f"  calls with violations: {summary.calls_with_violations} "
        f"({flagged_share(summary):.1%})",
        "latency",
        _latency("service", summary.service_latency),
        _latency("end-to-end", summary.end_to_end_latency),
        "violations by policy",
        *(
            f"  {policy:<34}{count:>7}"
            for policy, count in summary.violations_by_policy.items()
        ),
    ]
    evaluation = summary.evaluation
    if evaluation is not None:
        header = (
            f"  {'':<34}{'TP':>6}{'FP':>6}{'FN':>6}"
            f"   {'prec':>5}  {'rec':>5}  {'f1':>5}"
        )
        lines += [
            f"accuracy vs labels ({evaluation.labelled_calls} labelled calls, "
            f"{evaluation.unlabelled_calls} unlabelled, "
            f"{evaluation.labels_without_result} labels without a result)",
            header,
            *(_score_row(score) for score in evaluation.per_policy),
            _score_row(evaluation.micro),
            "accuracy by scenario tag (micro over policies)",
            *(_score_row(score) for score in evaluation.by_tag),
        ]
    if summary.error_samples:
        lines += [
            "record errors (first few)",
            *(f"  {e}" for e in summary.error_samples),
        ]
    lines += [
        f"audit trail: voice-audit {summary.tool_version}, "
        f"{summary.policy_count} policies, digest {summary.policy_digest[:16]}",
        f"environment: python {env.get('python')} on {env.get('os')}, "
        f"{env.get('available_cpus')} available CPU(s)",
    ]
    return "\n".join(lines)


def _mb(value: float | None) -> str:
    return "n/a" if value is None else f"{value:,.0f}"


def render_comparison(runs: Sequence[tuple[str, RunSummary]]) -> str:
    """A Markdown table comparing benchmark runs (one ``summary.json`` each)."""
    header = (
        "| run | calls | workers | wall s | calls/s | service p50 ms "
        "| service p99 ms | e2e p99 ms "
        "| peak RSS MiB (main / worker, shared incl.) | F1 |"
    )
    lines = [header, "|---" * (header.count("|") - 1) + "|"]
    for name, summary in runs:
        f1 = summary.evaluation.micro.f1 if summary.evaluation else None
        lines.append(
            f"| {name} | {summary.calls_audited:,} "
            f"| {summary.environment.get('workers', '?')} "
            f"| {summary.wall_seconds:.2f} | {summary.throughput_calls_per_s:,.0f} "
            f"| {summary.service_latency.p50_ms:.3f} "
            f"| {summary.service_latency.p99_ms:.3f} "
            f"| {summary.end_to_end_latency.p99_ms:.1f} "
            f"| {_mb(summary.peak_rss_mb)} / {_mb(summary.peak_worker_rss_mb)} "
            f"| {_ratio(f1).strip()} |"
        )
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class PolicyRow:
    """One row of the HTML per-policy table."""

    policy_id: str
    severity: str
    count: int
    score: Score | None


def policy_rows(
    summary: RunSummary, severities: dict[str, Severity]
) -> list[PolicyRow]:
    """Join violation counts, severities and (if labelled) scores by policy."""
    scores = (
        {score.name: score for score in summary.evaluation.per_policy}
        if summary.evaluation
        else {}
    )
    return [
        PolicyRow(policy, severities[policy].value, count, scores.get(policy))
        for policy, count in summary.violations_by_policy.items()
    ]


@cache
def _environment() -> Environment:
    environment = Environment(
        loader=PackageLoader("voice_audit"),
        autoescape=select_autoescape(["html", "xml"]),
        undefined=StrictUndefined,
        keep_trailing_newline=True,
    )
    environment.filters["ratio"] = ratio_filter
    return environment


def ratio_filter(value: float | None) -> str:
    """Jinja2 filter: a ratio to 3 decimals, or ``n/a`` when undefined."""
    return "n/a" if value is None else f"{value:.3f}"


def render_html(summary: RunSummary, severities: dict[str, Severity]) -> str:
    """A self-contained HTML report (inline CSS, no scripts, no external assets)."""
    template = _environment().get_template("report.html")
    return template.render(
        summary=summary,
        flagged_share=flagged_share(summary),
        policy_rows=policy_rows(summary, severities),
        samples_per_policy=SAMPLES_PER_POLICY,
    )
