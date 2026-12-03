from voice_audit.ingest import RecordError
from voice_audit.metrics import RunCollector
from voice_audit.models import AuditResult, GroundTruth, Severity, Violation
from voice_audit.report import render_text
from voice_audit.runner import Audited

SEVERITIES = {"pii_disclosure": Severity.CRITICAL}


def flagged(call_id: str) -> AuditResult:
    return AuditResult(
        call_id=call_id,
        violations=(
            Violation(
                policy_id="pii_disclosure",
                severity=Severity.CRITICAL,
                turn_index=1,
                evidence="phone: ******3210",
                message="m",
            ),
        ),
    )


def test_text_report_with_evaluation_and_errors() -> None:
    labels = {
        "c1": GroundTruth(call_id="c1", expected=("pii_disclosure",), tags=("t",))
    }
    collector = RunCollector(SEVERITIES, labels=labels)
    collector.add(Audited(flagged("c1"), 500_000, 900_000))
    collector.add(RecordError("calls.jsonl", 2, "turns: Field required"))
    text = render_text(collector.summary(0.5, {"workers": "2", "python": "3.12"}))
    assert "1 calls audited" in text
    assert "2 worker(s)" in text
    assert "pii_disclosure" in text
    assert "accuracy vs labels" in text
    assert "1.000" in text  # precision/recall of the single TP
    assert "calls.jsonl:2: turns: Field required" in text


def test_text_report_without_labels_or_calls() -> None:
    text = render_text(RunCollector(SEVERITIES).summary(0.0, {}))
    assert "0 calls audited" in text
    assert "accuracy vs labels" not in text
    assert "record errors (first few)" not in text
    assert "(0.0%)" in text


def test_undefined_ratios_rendered_as_na() -> None:
    labels = {"c1": GroundTruth(call_id="c1", expected=())}
    collector = RunCollector(SEVERITIES, labels=labels)
    collector.add(Audited(AuditResult(call_id="c1", violations=()), 1, 1))
    assert "n/a" in render_text(collector.summary(1.0, {}))
