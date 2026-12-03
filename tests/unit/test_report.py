import pytest

from voice_audit.ingest import RecordError
from voice_audit.metrics import RunCollector
from voice_audit.models import AuditResult, GroundTruth, Severity, Violation
from voice_audit.report import (
    flagged_share,
    policy_rows,
    ratio_filter,
    render_html,
    render_text,
)
from voice_audit.runner import Audited

SEVERITIES = {"pii_disclosure": Severity.CRITICAL}
DIGEST = "0123456789abcdef" * 4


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
    env = {"workers": "2", "python": "3.12"}
    text = render_text(collector.summary(0.5, env, policy_digest=DIGEST))
    assert "1 calls audited" in text
    assert f"1 policies, digest {DIGEST[:16]}" in text
    assert "2 worker(s)" in text
    assert "pii_disclosure" in text
    assert "accuracy vs labels" in text
    assert "1.000" in text  # precision/recall of the single TP
    assert "calls.jsonl:2: turns: Field required" in text


def test_text_report_without_labels_or_calls() -> None:
    text = render_text(RunCollector(SEVERITIES).summary(0.0, {}, policy_digest=DIGEST))
    assert "0 calls audited" in text
    assert "accuracy vs labels" not in text
    assert "record errors (first few)" not in text
    assert "(0.0%)" in text


HTML_SEVERITIES = {
    "pii_disclosure": Severity.CRITICAL,
    "abusive_language": Severity.HIGH,
}


class TestHtml:
    def collector(self, *, labelled: bool) -> RunCollector:
        labels = (
            {"c1": GroundTruth(call_id="c1", expected=("pii_disclosure",), tags=("t",))}
            if labelled
            else None
        )
        return RunCollector(HTML_SEVERITIES, labels=labels)

    def test_full_report(self) -> None:
        collector = self.collector(labelled=True)
        collector.add(Audited(flagged("c1"), 500_000, 900_000))
        collector.add(RecordError("calls.jsonl", 2, "turns: Field required"))
        summary = collector.summary(0.5, {"workers": "2"}, policy_digest=DIGEST)
        page = render_html(summary, HTML_SEVERITIES)
        assert page.startswith("<!DOCTYPE html>")
        assert "<script" not in page  # self-contained, no scripts
        assert "http" not in page  # no external assets
        assert DIGEST in page
        for policy in HTML_SEVERITIES:
            assert policy in page
        assert "Accuracy by scenario tag" in page
        assert "phone: ******3210" in page
        assert "calls.jsonl:2: turns: Field required" in page

    def test_untrusted_text_is_escaped(self) -> None:
        collector = self.collector(labelled=False)
        hostile = "<script>alert(1)</script>"
        collector.add(Audited(flagged(hostile), 1, 1))
        page = render_html(
            collector.summary(1.0, {}, policy_digest=DIGEST), HTML_SEVERITIES
        )
        assert hostile not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page

    def test_unlabelled_and_empty_run(self) -> None:
        summary = self.collector(labelled=False).summary(0.0, {}, policy_digest=DIGEST)
        page = render_html(summary, HTML_SEVERITIES)
        assert "Accuracy by scenario tag" not in page
        assert "No violations found." in page
        assert "Unreadable records" not in page

    def test_policy_rows_join_scores(self) -> None:
        collector = self.collector(labelled=True)
        collector.add(Audited(flagged("c1"), 1, 1))
        rows = policy_rows(
            collector.summary(1.0, {}, policy_digest=DIGEST), HTML_SEVERITIES
        )
        by_id = {row.policy_id: row for row in rows}
        pii = by_id["pii_disclosure"]
        assert (pii.severity, pii.count) == ("critical", 1)
        assert pii.score is not None
        assert pii.score.tp == 1
        assert by_id["abusive_language"].count == 0

    @pytest.mark.parametrize(("value", "text"), [(None, "n/a"), (0.5, "0.500")])
    def test_ratio_filter(self, value: float | None, text: str) -> None:
        assert ratio_filter(value) == text


def test_flagged_share() -> None:
    summary = RunCollector(SEVERITIES).summary(0.0, {}, policy_digest=DIGEST)
    assert flagged_share(summary) == 0.0


def test_undefined_ratios_rendered_as_na() -> None:
    labels = {"c1": GroundTruth(call_id="c1", expected=())}
    collector = RunCollector(SEVERITIES, labels=labels)
    collector.add(Audited(AuditResult(call_id="c1", violations=()), 1, 1))
    assert "n/a" in render_text(collector.summary(1.0, {}, policy_digest=DIGEST))
