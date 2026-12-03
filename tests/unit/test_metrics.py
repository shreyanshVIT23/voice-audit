from datetime import UTC, datetime
from types import ModuleType, SimpleNamespace

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from voice_audit import __version__, metrics
from voice_audit.ingest import RecordError
from voice_audit.metrics import (
    MAX_ERROR_SAMPLES,
    SAMPLES_PER_POLICY,
    Evaluator,
    RunCollector,
    latency_stats,
    load_resource_module,
    make_score,
    peak_rss_mb,
)
from voice_audit.models import AuditResult, GroundTruth, Severity, Violation
from voice_audit.runner import Audited

POLICIES = ("a", "b", "c")
SEVERITIES = {"a": Severity.LOW, "b": Severity.HIGH, "c": Severity.CRITICAL}
START = datetime(2026, 12, 3, tzinfo=UTC)
DIGEST = "ab" * 32


def result(call_id: str, *policies: str) -> AuditResult:
    return AuditResult(
        call_id=call_id,
        violations=tuple(
            Violation(
                policy_id=p,
                severity=SEVERITIES[p],
                turn_index=None,
                evidence="e",
                message="m",
            )
            for p in policies
        ),
    )


def truth(call_id: str, *expected: str, tags: tuple[str, ...] = ()) -> GroundTruth:
    return GroundTruth(call_id=call_id, expected=tuple(sorted(expected)), tags=tags)


class TestLatencyStats:
    def test_empty(self) -> None:
        stats = latency_stats([])
        assert stats.count == 0
        assert stats.p99_ms == 0.0

    def test_single_value(self) -> None:
        stats = latency_stats([2_000_000])
        assert stats.p50_ms == stats.p99_ms == stats.max_ms == 2.0

    def test_percentiles(self) -> None:
        stats = latency_stats([i * 1_000_000 for i in range(1, 101)])
        assert stats.count == 100
        assert stats.p50_ms == pytest.approx(50.5)
        assert stats.p99_ms == pytest.approx(99.01)
        assert stats.max_ms == 100.0
        assert stats.mean_ms == pytest.approx(50.5)

    @given(st.lists(st.integers(0, 10**12), min_size=1))
    @example([51, 51])  # regression: float rounding once gave p99 < p95
    def test_ordering_invariant(self, values: list[int]) -> None:
        stats = latency_stats(values)
        assert stats.p50_ms <= stats.p95_ms <= stats.p99_ms <= stats.max_ms


class TestMakeScore:
    def test_ratios(self) -> None:
        score = make_score("x", tp=8, fp=2, fn=8)
        assert score.precision == pytest.approx(0.8)
        assert score.recall == pytest.approx(0.5)
        assert score.f1 == pytest.approx(2 * 0.8 * 0.5 / 1.3)

    def test_undefined_ratios_are_none(self) -> None:
        score = make_score("x", 0, 0, 0)
        assert (score.precision, score.recall, score.f1) == (None, None, None)

    def test_never_flagged_but_expected(self) -> None:
        score = make_score("x", 0, 0, 3)
        assert score.precision is None
        assert score.recall == 0.0
        assert score.f1 == 0.0

    @given(st.integers(0, 10**6), st.integers(0, 10**6), st.integers(0, 10**6))
    def test_ratios_bounded(self, tp: int, fp: int, fn: int) -> None:
        score = make_score("x", tp, fp, fn)
        for value in (score.precision, score.recall, score.f1):
            assert value is None or 0.0 <= value <= 1.0


class TestEvaluator:
    def test_confusion_counts(self) -> None:
        labels = {
            "1": truth("1", "a", tags=("adversarial",)),
            "2": truth("2", "b"),
            "3": truth("3"),
        }
        evaluator = Evaluator(POLICIES, labels)
        evaluator.add(result("1", "a"))  # TP a
        evaluator.add(result("2", "c"))  # FN b, FP c
        evaluator.add(result("extra", "a"))  # unlabelled
        evaluation = evaluator.evaluation()
        scores = {s.name: (s.tp, s.fp, s.fn) for s in evaluation.per_policy}
        assert scores == {"a": (1, 0, 0), "b": (0, 0, 1), "c": (0, 1, 0)}
        assert (evaluation.micro.tp, evaluation.micro.fp, evaluation.micro.fn) == (
            1,
            1,
            1,
        )
        assert evaluation.labelled_calls == 2
        assert evaluation.unlabelled_calls == 1
        assert evaluation.labels_without_result == 1  # call "3"
        (tag,) = evaluation.by_tag
        assert (tag.name, tag.tp) == ("adversarial", 1)

    @given(
        st.lists(
            st.tuples(
                st.sets(st.sampled_from(POLICIES)), st.sets(st.sampled_from(POLICIES))
            ),
            max_size=30,
        )
    )
    def test_counts_conserve_labels_and_predictions(
        self, rows: list[tuple[set[str], set[str]]]
    ) -> None:
        labels = {
            str(i): truth(str(i), *expected) for i, (expected, _) in enumerate(rows)
        }
        evaluator = Evaluator(POLICIES, labels)
        for i, (_, predicted) in enumerate(rows):
            evaluator.add(result(str(i), *sorted(predicted)))
        micro = evaluator.evaluation().micro
        assert micro.tp + micro.fn == sum(len(e) for e, _ in rows)
        assert micro.tp + micro.fp == sum(len(p) for _, p in rows)


class TestPeakRss:
    def fake_resource(self, own: int, children: int) -> SimpleNamespace:
        usage = {0: own, -1: children}
        return SimpleNamespace(
            RUSAGE_SELF=0,
            RUSAGE_CHILDREN=-1,
            getrusage=lambda who: SimpleNamespace(ru_maxrss=usage[who]),
        )

    def test_unavailable_on_windows(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(metrics, "_RESOURCE", None)
        assert peak_rss_mb() == (None, None)

    def test_linux_units_are_kib(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(metrics, "_RESOURCE", self.fake_resource(2048, 0))
        monkeypatch.setattr(metrics.sys, "platform", "linux")
        assert peak_rss_mb() == (2.0, None)  # no children -> None

    def test_macos_units_are_bytes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mib = 1024 * 1024
        monkeypatch.setattr(metrics, "_RESOURCE", self.fake_resource(3 * mib, mib))
        monkeypatch.setattr(metrics.sys, "platform", "darwin")
        assert peak_rss_mb() == (3.0, 1.0)

    def test_summary_carries_peak_rss(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(metrics, "peak_rss_mb", lambda: (12.0, 7.0))
        summary = RunCollector(SEVERITIES).summary(1.0, {}, policy_digest=DIGEST)
        assert (summary.peak_rss_mb, summary.peak_worker_rss_mb) == (12.0, 7.0)

    @pytest.mark.parametrize("available", [True, False])
    def test_load_resource_module(
        self, monkeypatch: pytest.MonkeyPatch, *, available: bool
    ) -> None:
        sentinel = ModuleType("resource")

        def fake_import(name: str) -> ModuleType:
            assert name == "resource"
            if not available:
                raise ImportError(name)
            return sentinel

        monkeypatch.setattr(metrics.importlib, "import_module", fake_import)
        assert load_resource_module() is (sentinel if available else None)


class TestRunCollector:
    def test_summary(self) -> None:
        collector = RunCollector(SEVERITIES, labels={"1": truth("1", "c")})
        collector.add(Audited(result("1", "c", "a"), 1_000_000, 2_000_000))
        collector.add(Audited(result("1"), 3_000_000, 4_000_000))  # duplicate id
        collector.add(RecordError("in.jsonl", 7, "bad json"))
        summary = collector.summary(2.0, {"workers": "1"}, policy_digest=DIGEST)
        assert (summary.tool_version, summary.policy_digest) == (__version__, DIGEST)
        assert summary.policy_count == len(SEVERITIES)
        assert summary.calls_audited == 2
        assert summary.duplicate_call_ids == 1
        assert summary.record_errors == 1
        assert summary.error_samples == ("in.jsonl:7: bad json",)
        assert summary.calls_with_violations == 1
        assert summary.violations_by_policy == {"a": 1, "b": 0, "c": 1}
        assert summary.violations_by_severity["critical"] == 1
        assert summary.throughput_calls_per_s == 1.0
        assert summary.service_latency.max_ms == 3.0
        assert summary.evaluation is not None

    def test_without_labels_and_zero_time(self) -> None:
        summary = RunCollector(SEVERITIES).summary(0.0, {}, policy_digest=DIGEST)
        assert summary.evaluation is None
        assert summary.throughput_calls_per_s == 0.0

    def test_violation_samples_capped_per_policy_and_ordered(self) -> None:
        collector = RunCollector(SEVERITIES)
        for i in range(SAMPLES_PER_POLICY + 3):
            collector.add(Audited(result(f"a{i}", "a"), 1, 1))
        collector.add(Audited(result("c0", "c"), 1, 1))
        samples = collector.summary(1.0, {}, policy_digest=DIGEST).violation_samples
        assert [s.policy_id for s in samples] == ["c"] + ["a"] * SAMPLES_PER_POLICY
        assert samples[1].call_id == "a0"  # first seen kept, in order
        assert samples[0].severity is Severity.CRITICAL

    def test_error_samples_are_capped(self) -> None:
        collector = RunCollector(SEVERITIES)
        for line in range(MAX_ERROR_SAMPLES + 5):
            collector.add(RecordError("f", line, "x"))
        summary = collector.summary(1.0, {}, policy_digest=DIGEST)
        assert summary.record_errors == MAX_ERROR_SAMPLES + 5
        assert len(summary.error_samples) == MAX_ERROR_SAMPLES
