"""Human-readable rendering of a :class:`~voice_audit.metrics.RunSummary`.

Plain text for the terminal now; the HTML report (Jinja2, autoescaped) is
added on top of the same summary model, so both always agree.
"""

from voice_audit.metrics import LatencyStats, RunSummary, Score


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


def render_text(summary: RunSummary) -> str:
    """A compact multi-line report for the terminal."""
    env = summary.environment
    share = (
        summary.calls_with_violations / summary.calls_audited
        if summary.calls_audited
        else 0.0
    )
    lines = [
        f"voice-audit: {summary.calls_audited} calls audited in "
        f"{summary.wall_seconds:.2f} s "
        f"({summary.throughput_calls_per_s:,.0f} calls/s, "
        f"{env.get('workers', '?')} worker(s))",
        f"  record errors: {summary.record_errors}   "
        f"duplicate call ids: {summary.duplicate_call_ids}",
        f"  calls with violations: {summary.calls_with_violations} ({share:.1%})",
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
