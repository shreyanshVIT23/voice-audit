"""Run statistics, latency percentiles and accuracy against ground truth.

Everything is accumulated incrementally while results stream past, so the
collector's memory is O(policies + tags) plus one latency sample per call.

Accuracy is scored at **call level per policy**: for each (call, policy)
pair the auditor either flagged it or not, and the label either expected it
or not. Precision is ``None`` (not 0 or 1) when a policy was never flagged:
an undefined ratio is reported as undefined rather than flattered.
"""

import importlib
import statistics
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import ModuleType
from typing import Final

from pydantic import BaseModel, ConfigDict

from voice_audit import __version__
from voice_audit.ingest import RecordError
from voice_audit.models import AuditResult, GroundTruth, Severity
from voice_audit.runner import Audited, Outcome

NS_PER_MS: Final = 1_000_000
MAX_ERROR_SAMPLES: Final = 20
#: Example violations kept per policy, so one noisy policy cannot crowd out
#: the rest and memory stays O(policies).
SAMPLES_PER_POLICY: Final = 5
_PERCENTILES: Final = 100
_MIN_QUANTILE_POINTS: Final = 2

_REPORT_CONFIG: Final = ConfigDict(frozen=True, extra="forbid")


class LatencyStats(BaseModel):
    """Latency distribution in milliseconds."""

    model_config = _REPORT_CONFIG

    count: int
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float


class Score(BaseModel):
    """Confusion counts and derived ratios (``None`` when undefined)."""

    model_config = _REPORT_CONFIG

    name: str
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None


class Evaluation(BaseModel):
    """Accuracy of a run against labels."""

    model_config = _REPORT_CONFIG

    labelled_calls: int
    unlabelled_calls: int
    labels_without_result: int
    per_policy: tuple[Score, ...]
    micro: Score
    by_tag: tuple[Score, ...]


class ViolationSample(BaseModel):
    """One example violation for the report (evidence is already PII-masked)."""

    model_config = _REPORT_CONFIG

    call_id: str
    policy_id: str
    severity: Severity
    turn_index: int | None
    evidence: str
    message: str


class RunSummary(BaseModel):
    """Everything ``summary.json`` and the reports are rendered from."""

    model_config = _REPORT_CONFIG

    tool_version: str
    policy_digest: str
    policy_count: int
    calls_audited: int
    record_errors: int
    duplicate_call_ids: int
    calls_with_violations: int
    violations_by_policy: dict[str, int]
    violations_by_severity: dict[str, int]
    wall_seconds: float
    throughput_calls_per_s: float
    service_latency: LatencyStats
    end_to_end_latency: LatencyStats
    peak_rss_mb: float | None
    peak_worker_rss_mb: float | None
    environment: dict[str, str]
    evaluation: Evaluation | None
    error_samples: tuple[str, ...]
    violation_samples: tuple[ViolationSample, ...]


def load_resource_module() -> ModuleType | None:
    """The POSIX ``resource`` module, or ``None`` where it does not exist (Windows)."""
    try:
        return importlib.import_module("resource")
    except ImportError:
        return None


_RESOURCE: ModuleType | None = load_resource_module()


def peak_rss_mb() -> tuple[float | None, float | None]:
    """Peak resident memory (MiB) of this process and of its largest child.

    Uses ``getrusage``: ``ru_maxrss`` is KiB on Linux and bytes on macOS. The
    child figure covers worker processes that have exited (pool shut down),
    and is ``None`` when there were none. Both are ``None`` on Windows.

    The worker figure is an upper bound: Linux workers are forked, and a
    forked child's RSS includes the pages it still shares with the parent.
    ``ru_maxrss`` never decreases within a process, so benchmark each
    configuration in its own process (see ``scripts/bench.sh``).
    """
    if _RESOURCE is None:
        return None, None
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    own = float(_RESOURCE.getrusage(_RESOURCE.RUSAGE_SELF).ru_maxrss) / divisor
    child_raw = float(_RESOURCE.getrusage(_RESOURCE.RUSAGE_CHILDREN).ru_maxrss)
    return own, (child_raw / divisor if child_raw else None)


def latency_stats(values_ns: Sequence[int]) -> LatencyStats:
    """Mean, p50/p95/p99 (inclusive method) and max, converted to ms."""
    if not values_ns:
        return LatencyStats(
            count=0, mean_ms=0.0, p50_ms=0.0, p95_ms=0.0, p99_ms=0.0, max_ms=0.0
        )
    # Interpolate on exact integer nanoseconds, convert to ms last: converting
    # first lets float rounding produce p99 < p95 for equal samples (found by
    # Hypothesis with [51, 51]).
    if len(values_ns) < _MIN_QUANTILE_POINTS:
        p50 = p95 = p99 = float(values_ns[0])
    else:
        cuts = statistics.quantiles(values_ns, n=_PERCENTILES, method="inclusive")
        p50, p95, p99 = cuts[49], cuts[94], cuts[98]
    return LatencyStats(
        count=len(values_ns),
        mean_ms=statistics.fmean(values_ns) / NS_PER_MS,
        p50_ms=p50 / NS_PER_MS,
        p95_ms=p95 / NS_PER_MS,
        p99_ms=p99 / NS_PER_MS,
        max_ms=max(values_ns) / NS_PER_MS,
    )


def make_score(name: str, tp: int, fp: int, fn: int) -> Score:
    """Precision, recall and F1 from counts; ``None`` where the ratio is 0/0."""
    flagged = tp + fp
    actual = tp + fn
    f1_denominator = 2 * tp + fp + fn
    return Score(
        name=name,
        tp=tp,
        fp=fp,
        fn=fn,
        precision=tp / flagged if flagged else None,
        recall=tp / actual if actual else None,
        f1=2 * tp / f1_denominator if f1_denominator else None,
    )


@dataclass(slots=True)
class _Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def add(self, predicted: set[str], expected: set[str]) -> None:
        self.tp += len(predicted & expected)
        self.fp += len(predicted - expected)
        self.fn += len(expected - predicted)


@dataclass(slots=True)
class Evaluator:
    """Incremental call-level, per-policy confusion counts."""

    policy_ids: tuple[str, ...]
    labels: Mapping[str, GroundTruth]
    _per_policy: dict[str, _Counts] = field(init=False)
    _by_tag: dict[str, _Counts] = field(default_factory=dict)
    _micro: _Counts = field(default_factory=_Counts)
    _labelled: set[str] = field(default_factory=set)
    _unlabelled: int = 0

    def __post_init__(self) -> None:
        """One counter per known policy."""
        self._per_policy = {policy: _Counts() for policy in self.policy_ids}

    def add(self, result: AuditResult) -> None:
        """Score one result against its label (if it has one)."""
        truth = self.labels.get(result.call_id)
        if truth is None:
            self._unlabelled += 1
            return
        self._labelled.add(result.call_id)
        predicted = {violation.policy_id for violation in result.violations}
        expected = set(truth.expected)
        for policy, counts in self._per_policy.items():
            counts.add(predicted & {policy}, expected & {policy})
        self._micro.add(predicted, expected)
        for tag in truth.tags:
            self._by_tag.setdefault(tag, _Counts()).add(predicted, expected)

    def evaluation(self) -> Evaluation:
        """Freeze the counts into an :class:`Evaluation`."""
        return Evaluation(
            labelled_calls=len(self._labelled),
            unlabelled_calls=self._unlabelled,
            labels_without_result=len(self.labels.keys() - self._labelled),
            per_policy=tuple(
                make_score(policy, c.tp, c.fp, c.fn)
                for policy, c in self._per_policy.items()
            ),
            micro=make_score("micro", self._micro.tp, self._micro.fp, self._micro.fn),
            by_tag=tuple(
                make_score(tag, c.tp, c.fp, c.fn)
                for tag, c in sorted(self._by_tag.items())
            ),
        )


@dataclass(slots=True)
class RunCollector:
    """Accumulates a run's statistics as outcomes stream past."""

    severities: Mapping[str, Severity]
    labels: Mapping[str, GroundTruth] | None = None
    audited: int = 0
    errors: int = 0
    duplicates: int = 0
    flagged_calls: int = 0
    by_policy: Counter[str] = field(default_factory=Counter)
    by_severity: Counter[str] = field(default_factory=Counter)
    service_ns: list[int] = field(default_factory=list)
    end_to_end_ns: list[int] = field(default_factory=list)
    error_samples: list[str] = field(default_factory=list)
    violation_samples: list[ViolationSample] = field(default_factory=list)
    _seen: set[str] = field(default_factory=set)
    _evaluator: Evaluator | None = None

    def __post_init__(self) -> None:
        """Set up accuracy scoring when labels were supplied."""
        if self.labels is not None:
            self._evaluator = Evaluator(tuple(self.severities), self.labels)

    def add(self, outcome: Outcome) -> None:
        """Record one outcome."""
        if isinstance(outcome, RecordError):
            self.errors += 1
            if len(self.error_samples) < MAX_ERROR_SAMPLES:
                self.error_samples.append(
                    f"{outcome.source}:{outcome.line}: {outcome.error}"
                )
            return
        self._add_audited(outcome)

    def _add_audited(self, outcome: Audited) -> None:
        result = outcome.result
        self.audited += 1
        if result.call_id in self._seen:
            self.duplicates += 1
        self._seen.add(result.call_id)
        if result.violations:
            self.flagged_calls += 1
        for violation in result.violations:
            self.by_policy[violation.policy_id] += 1
            self.by_severity[violation.severity.value] += 1
            if self.by_policy[violation.policy_id] <= SAMPLES_PER_POLICY:
                self.violation_samples.append(
                    ViolationSample(
                        call_id=result.call_id,
                        policy_id=violation.policy_id,
                        severity=violation.severity,
                        turn_index=violation.turn_index,
                        evidence=violation.evidence,
                        message=violation.message,
                    )
                )
        self.service_ns.append(outcome.service_ns)
        self.end_to_end_ns.append(outcome.end_to_end_ns)
        if self._evaluator is not None:
            self._evaluator.add(result)

    def summary(
        self,
        wall_seconds: float,
        environment: dict[str, str],
        *,
        policy_digest: str,
    ) -> RunSummary:
        """Freeze into a :class:`RunSummary`, stamped with what produced it."""
        own_rss, worker_rss = peak_rss_mb()
        return RunSummary(
            peak_rss_mb=own_rss,
            peak_worker_rss_mb=worker_rss,
            tool_version=__version__,
            policy_digest=policy_digest,
            policy_count=len(self.severities),
            calls_audited=self.audited,
            record_errors=self.errors,
            duplicate_call_ids=self.duplicates,
            calls_with_violations=self.flagged_calls,
            violations_by_policy={p: self.by_policy[p] for p in self.severities},
            violations_by_severity={
                s.value: self.by_severity[s.value] for s in Severity
            },
            wall_seconds=wall_seconds,
            throughput_calls_per_s=self.audited / wall_seconds if wall_seconds else 0.0,
            service_latency=latency_stats(self.service_ns),
            end_to_end_latency=latency_stats(self.end_to_end_ns),
            environment=environment,
            evaluation=self._evaluator.evaluation() if self._evaluator else None,
            error_samples=tuple(self.error_samples),
            violation_samples=tuple(
                sorted(
                    self.violation_samples,
                    key=lambda sample: (-sample.severity.rank, sample.policy_id),
                )
            ),
        )
