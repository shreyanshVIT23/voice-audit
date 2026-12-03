from collections.abc import Iterator

import pytest

from voice_audit import runner
from voice_audit.generator import GeneratorConfig, generate
from voice_audit.ingest import RawRecord, RecordError
from voice_audit.models import Call
from voice_audit.policies import PolicySet
from voice_audit.runner import (
    MAX_DEFAULT_WORKERS,
    Audited,
    audit_stream,
    available_cpus,
    default_workers,
    describe_environment,
)


def sample(count: int, seed: int = 5) -> list[Call | RecordError]:
    records: list[Call | RecordError] = [
        call for call, _ in generate(count, GeneratorConfig(seed=seed))
    ]
    records.insert(3, RecordError("in.jsonl", 4, "bad"))
    return records


def results_only(outcomes: list[runner.Outcome]) -> list[object]:
    return [o.result if isinstance(o, Audited) else o for o in outcomes]


class TestCpuDetection:
    def test_available_cpus_positive(self) -> None:
        assert available_cpus() >= 1

    def test_fallback_without_affinity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delattr(runner.os, "sched_getaffinity", raising=False)
        monkeypatch.setattr(runner.os, "cpu_count", lambda: None)
        assert available_cpus() == 1

    def test_uses_affinity_when_present(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            runner.os, "sched_getaffinity", lambda _pid: {0, 1, 2}, raising=False
        )
        assert available_cpus() == 3

    def test_default_workers_capped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(runner, "available_cpus", lambda: 64)
        assert default_workers() == MAX_DEFAULT_WORKERS

    def test_environment_description(self) -> None:
        env = describe_environment(3)
        assert env["workers"] == "3"
        assert {"python", "os", "logical_cpus", "available_cpus"} <= env.keys()

    def test_environment_starts_no_child_process(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # These two run `uname -p` on Linux, which would pollute RUSAGE_CHILDREN.
        def forbidden() -> str:
            raise AssertionError("spawns a subprocess on Linux")

        monkeypatch.setattr(runner.platform, "platform", forbidden)
        monkeypatch.setattr(runner.platform, "processor", forbidden)
        assert describe_environment(1)["os"]


class TestValidation:
    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            ({"workers": 0}, "workers"),
            ({"chunksize": 0}, "chunksize"),
            ({"max_in_flight": 0}, "max_in_flight"),
        ],
    )
    def test_bad_arguments(
        self, default_policies: PolicySet, kwargs: dict[str, int], message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            audit_stream([], default_policies, **kwargs)


class TestInProcess:
    def test_one_outcome_per_record_in_order(self, default_policies: PolicySet) -> None:
        records = sample(20)
        outcomes = list(audit_stream(records, default_policies))
        assert len(outcomes) == len(records)
        for record, outcome in zip(records, outcomes, strict=True):
            if isinstance(record, RecordError):
                assert outcome is record
            else:
                assert isinstance(outcome, Audited)
                assert outcome.result.call_id == record.call_id
                assert outcome.service_ns > 0
                assert outcome.end_to_end_ns >= outcome.service_ns

    def test_streams_lazily(self, default_policies: PolicySet) -> None:
        consumed = 0

        def source() -> Iterator[Call | RecordError]:
            nonlocal consumed
            for record in sample(50):
                consumed += 1
                yield record

        stream = audit_stream(source(), default_policies)
        next(stream)
        assert consumed == 1


class TestPool:
    """Uses real worker processes (spawn on Windows), so kept small."""

    def test_pool_matches_in_process(self, default_policies: PolicySet) -> None:
        records = sample(120)
        reference = list(audit_stream(records, default_policies, workers=1))
        pooled = list(
            audit_stream(
                records, default_policies, workers=2, chunksize=7, max_in_flight=3
            )
        )
        assert results_only(pooled) == results_only(reference)
        audited = [o for o in pooled if isinstance(o, Audited)]
        assert all(o.end_to_end_ns >= o.service_ns > 0 for o in audited)

    def test_raw_lines_parsed_in_workers(self, default_policies: PolicySet) -> None:
        records = sample(60)
        raw = [
            r
            if isinstance(r, RecordError)
            else RawRecord("in.jsonl", i, r.model_dump_json().encode())
            for i, r in enumerate(records, start=1)
        ]
        raw.append(RawRecord("in.jsonl", 99, b'{"call_id": 1}'))
        reference = results_only(list(audit_stream(records, default_policies)))
        for workers in (1, 2):
            outcomes = list(
                audit_stream(raw, default_policies, workers=workers, chunksize=7)
            )
            *audited, invalid = results_only(outcomes)
            assert audited == reference
            assert isinstance(invalid, RecordError)
            assert (invalid.source, invalid.line) == ("in.jsonl", 99)
            assert "call_id" in invalid.error

    def test_bounded_in_flight(self, default_policies: PolicySet) -> None:
        consumed = 0

        def source() -> Iterator[Call | RecordError]:
            nonlocal consumed
            for record in sample(400):
                consumed += 1
                yield record

        stream = audit_stream(
            source(), default_policies, workers=2, chunksize=5, max_in_flight=2
        )
        next(stream)
        # At most max_in_flight chunks were read before the first result.
        assert consumed <= 2 * 5
        rest = list(stream)
        assert len(rest) == 400  # 401 records in total, one already taken
