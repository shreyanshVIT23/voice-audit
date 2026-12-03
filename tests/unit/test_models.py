from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from voice_audit.models import (
    MAX_CALL_ID_CHARS,
    MAX_TURN_CHARS,
    AuditResult,
    Call,
    GroundTruth,
    Severity,
    Speaker,
    Turn,
    Violation,
)

START = datetime(2026, 12, 3, 5, 30, tzinfo=UTC)


def turn(index: int = 0, start: int = 0, end: int = 10, text: str = "hi") -> Turn:
    return Turn(
        index=index, speaker=Speaker.AGENT, text=text, start_ms=start, end_ms=end
    )


def violation(severity: Severity) -> Violation:
    return Violation(
        policy_id="p", severity=severity, turn_index=0, evidence="e", message="m"
    )


class TestSeverity:
    def test_rank_is_strictly_increasing(self) -> None:
        ordered = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        ranks = [severity.rank for severity in ordered]
        assert ranks == sorted(ranks)
        assert len(set(ranks)) == len(ranks)

    def test_every_member_has_a_rank(self) -> None:
        for severity in Severity:
            assert severity.rank > 0


class TestTurn:
    def test_valid_turn(self) -> None:
        assert turn(start=5, end=5).end_ms == 5

    def test_end_before_start_rejected(self) -> None:
        with pytest.raises(ValidationError, match="end_ms"):
            turn(start=10, end=5)

    def test_negative_index_rejected(self) -> None:
        with pytest.raises(ValidationError, match="greater than or equal"):
            turn(index=-1)

    def test_text_length_capped(self) -> None:
        with pytest.raises(ValidationError, match="at most"):
            turn(text="x" * (MAX_TURN_CHARS + 1))

    def test_strict_mode_rejects_numeric_string(self) -> None:
        with pytest.raises(ValidationError, match="valid integer"):
            Turn.model_validate(
                {
                    "index": "0",
                    "speaker": Speaker.AGENT,
                    "text": "hi",
                    "start_ms": 0,
                    "end_ms": 1,
                }
            )

    def test_unknown_input_field_is_ignored(self) -> None:
        parsed = Turn.model_validate_json(
            '{"index":0,"speaker":"agent","text":"","start_ms":0,'
            '"end_ms":1,"emotion":"angry"}'
        )
        assert parsed == turn(end=1, text="")
        assert "emotion" not in parsed.model_dump()

    def test_unknown_field_still_rejected_on_output_models(self) -> None:
        with pytest.raises(ValidationError, match="Extra inputs"):
            AuditResult.model_validate_json('{"call_id":"c","violations":[],"x":1}')

    def test_known_fields_stay_strict_when_extras_are_ignored(self) -> None:
        with pytest.raises(ValidationError, match="valid integer"):
            Turn.model_validate_json(
                '{"index":"0","speaker":"agent","text":"","start_ms":0,'
                '"end_ms":1,"emotion":"angry"}'
            )

    def test_frozen(self) -> None:
        with pytest.raises(ValidationError, match="frozen"):
            turn().text = "changed"  # type: ignore[misc]


class TestCall:
    def test_json_round_trip(self) -> None:
        call = Call(call_id="c", started_at=START, turns=(turn(),))
        assert Call.model_validate_json(call.model_dump_json()) == call

    def test_json_accepts_iso_datetime_and_enum_values(self) -> None:
        call = Call.model_validate_json(
            '{"call_id":"c","started_at":"2026-12-03T11:00:00+05:30",'
            '"turns":[{"index":0,"speaker":"customer","text":"hello",'
            '"start_ms":0,"end_ms":100}]}'
        )
        assert call.turns[0].speaker is Speaker.CUSTOMER
        assert call.started_at == START
        assert call.customer_on_dnc is False

    def test_naive_datetime_rejected(self) -> None:
        with pytest.raises(ValidationError, match="timezone"):
            Call(call_id="c", started_at=datetime(2026, 12, 3), turns=())

    def test_empty_call_id_rejected(self) -> None:
        with pytest.raises(ValidationError, match="at least 1"):
            Call(call_id="", started_at=START, turns=())

    def test_long_call_id_rejected(self) -> None:
        with pytest.raises(ValidationError, match="at most"):
            Call(call_id="c" * (MAX_CALL_ID_CHARS + 1), started_at=START, turns=())

    def test_turn_indices_must_be_contiguous(self) -> None:
        with pytest.raises(ValidationError, match="position 1 has index 2"):
            Call(
                call_id="c",
                started_at=START,
                turns=(turn(0), turn(2, start=20, end=30)),
            )

    def test_turn_starts_must_not_decrease(self) -> None:
        with pytest.raises(ValidationError, match="starts before"):
            Call(
                call_id="c",
                started_at=START,
                turns=(turn(0, start=100, end=200), turn(1, start=50, end=60)),
            )

    def test_overlapping_turns_allowed(self) -> None:
        call = Call(
            call_id="c",
            started_at=START,
            turns=(turn(0, start=0, end=500), turn(1, start=100, end=200)),
        )
        assert call.duration_ms == 500

    def test_duration_of_empty_call_is_zero(self) -> None:
        assert Call(call_id="c", started_at=START, turns=()).duration_ms == 0


class TestGroundTruth:
    def test_canonical_labels(self) -> None:
        truth = GroundTruth(call_id="c", expected=("a", "b"), tags=("t",))
        assert truth.expected == ("a", "b")

    @pytest.mark.parametrize("expected", [("b", "a"), ("a", "a")])
    def test_unsorted_or_duplicate_rejected(self, expected: tuple[str, ...]) -> None:
        with pytest.raises(ValidationError, match="unique and sorted"):
            GroundTruth(call_id="c", expected=expected)


class TestAuditResult:
    def test_clean_result(self) -> None:
        result = AuditResult(call_id="c", violations=())
        assert result.passed
        assert result.max_severity is None

    def test_max_severity_uses_rank_not_string_order(self) -> None:
        # Alphabetically "medium" > "critical"; by rank critical wins.
        result = AuditResult(
            call_id="c",
            violations=(violation(Severity.MEDIUM), violation(Severity.CRITICAL)),
        )
        assert not result.passed
        assert result.max_severity is Severity.CRITICAL

    def test_violation_requires_evidence(self) -> None:
        with pytest.raises(ValidationError, match="at least 1"):
            Violation(
                policy_id="p",
                severity=Severity.LOW,
                turn_index=None,
                evidence="",
                message="m",
            )
