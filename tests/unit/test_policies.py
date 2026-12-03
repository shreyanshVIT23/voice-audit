from pathlib import Path

import pytest
from pydantic import ValidationError

from voice_audit.models import Severity
from voice_audit.pii import PiiKind
from voice_audit.policies import (
    CallWindowSpec,
    PatternSpec,
    PiiSpec,
    PolicyLoadError,
    PolicySet,
    check_regex,
    load_policies,
    parse_policy_document,
    policy_digest,
)

PATTERN_POLICY = """
version: 1
policies:
  - id: {pid}
    description: d
    severity: high
    detector:
      kind: pattern
      patterns: ['\\bbad\\b']
"""


def doc(pid: str = "p1") -> str:
    return PATTERN_POLICY.format(pid=pid)


class TestCheckRegex:
    def test_valid_pattern_returned_unchanged(self) -> None:
        assert check_regex(r"\bfoo\b") == r"\bfoo\b"

    def test_invalid_pattern(self) -> None:
        with pytest.raises(ValueError, match="invalid regex"):
            check_regex("(unclosed")

    @pytest.mark.parametrize("pattern", ["a*", "(x)?", "|y"])
    def test_empty_matching_pattern(self, pattern: str) -> None:
        with pytest.raises(ValueError, match="empty string"):
            check_regex(pattern)


class TestParsePolicyDocument:
    def test_minimal_document(self) -> None:
        policy_set = parse_policy_document(doc())
        (policy,) = policy_set.policies
        assert policy.id == "p1"
        assert policy.severity is Severity.HIGH
        assert isinstance(policy.detector, PatternSpec)
        assert policy.detector.speaker == "agent"  # default scope

    def test_enum_list_from_yaml(self) -> None:
        text = """
version: 1
policies:
  - id: pii
    description: d
    severity: critical
    detector: {kind: pii, types: [card, phone]}
"""
        detector = parse_policy_document(text).policies[0].detector
        assert isinstance(detector, PiiSpec)
        assert detector.types == (PiiKind.CARD, PiiKind.PHONE)

    def test_invalid_yaml(self) -> None:
        with pytest.raises(PolicyLoadError, match=r"src\.yaml: invalid YAML"):
            parse_policy_document("version: [1", source="src.yaml")

    def test_python_tags_are_refused(self) -> None:
        # safe_load must refuse to construct arbitrary objects.
        with pytest.raises(PolicyLoadError, match="invalid YAML"):
            parse_policy_document("!!python/object/apply:os.system ['echo hi']")

    def test_non_json_yaml_types_are_refused(self) -> None:
        with pytest.raises(PolicyLoadError, match="unsupported YAML value"):
            parse_policy_document("version: 2026-12-03")

    def test_nan_is_refused(self) -> None:
        with pytest.raises(PolicyLoadError, match="unsupported YAML value"):
            parse_policy_document("version: .nan")

    @pytest.mark.parametrize(
        ("text", "message"),
        [
            ("version: 2\npolicies: []", "version"),
            ("version: 1\npolicies: []", "at least 1"),
            (doc("Bad-Id"), "should match pattern"),
            (doc().replace("severity: high", "severity: extreme"), "severity"),
            (doc().replace("kind: pattern", "kind: telepathy"), "telepathy"),
            (doc().replace("description: d", "description: d\n    owner: x"), "Extra"),
            (doc().replace(r"'\bbad\b'", "'(oops'"), "invalid regex"),
            (doc().replace(r"'\bbad\b'", "'x*'"), "empty string"),
            ("- just\n- a list", "PolicySet"),
            ("", "PolicySet"),
        ],
    )
    def test_validation_errors(self, text: str, message: str) -> None:
        with pytest.raises(PolicyLoadError, match=message):
            parse_policy_document(text)

    def test_strict_mode_rejects_string_numbers(self) -> None:
        text = """
version: 1
policies:
  - id: w
    description: d
    severity: low
    detector:
      kind: must_precede
      within_agent_turns: "2"
      required: ['x']
"""
        with pytest.raises(PolicyLoadError, match="valid integer"):
            parse_policy_document(text)

    def test_duplicate_ids_rejected(self) -> None:
        text = doc("dup") + doc("dup").split("policies:\n")[1]
        with pytest.raises(PolicyLoadError, match="duplicate policy id 'dup'"):
            parse_policy_document(text)


class TestPolicyDigest:
    def test_is_hex_sha256_and_stable_across_loads(self) -> None:
        first = policy_digest(parse_policy_document(doc()))
        assert len(first) == 64
        assert int(first, 16) >= 0
        assert policy_digest(parse_policy_document(doc())) == first

    def test_ignores_comments_and_formatting(self) -> None:
        commented = "# a comment\n" + doc().replace("high", "high   # sev")
        assert policy_digest(parse_policy_document(commented)) == policy_digest(
            parse_policy_document(doc())
        )

    @pytest.mark.parametrize(
        ("old", "new"),
        [("high", "low"), ("bad", "worse"), ("p1", "p2")],
    )
    def test_changes_when_meaning_changes(self, old: str, new: str) -> None:
        changed = doc().replace(old, new)
        assert changed != doc()
        assert policy_digest(parse_policy_document(changed)) != policy_digest(
            parse_policy_document(doc())
        )


class TestCallWindowSpec:
    def test_start_must_precede_end(self) -> None:
        with pytest.raises(ValidationError, match="must be < end_hour"):
            CallWindowSpec(
                kind="call_window", utc_offset_minutes=0, start_hour=21, end_hour=9
            )

    def test_offset_bounds(self) -> None:
        with pytest.raises(ValidationError, match="less than or equal"):
            CallWindowSpec(
                kind="call_window",
                utc_offset_minutes=15 * 60,
                start_hour=0,
                end_hour=1,
            )


class TestLoadPolicies:
    def test_single_file(self, tmp_path: Path) -> None:
        path = tmp_path / "one.yaml"
        path.write_text(doc(), encoding="utf-8")
        assert [p.id for p in load_policies(path).policies] == ["p1"]

    def test_directory_is_merged_in_sorted_order(self, tmp_path: Path) -> None:
        (tmp_path / "b.yml").write_text(doc("second"), encoding="utf-8")
        (tmp_path / "a.yaml").write_text(doc("first"), encoding="utf-8")
        (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
        (tmp_path / "sub.yaml").mkdir()  # directories are skipped
        ids = [p.id for p in load_policies(tmp_path).policies]
        assert ids == ["first", "second"]

    def test_duplicate_ids_across_files(self, tmp_path: Path) -> None:
        (tmp_path / "a.yaml").write_text(doc("same"), encoding="utf-8")
        (tmp_path / "b.yaml").write_text(doc("same"), encoding="utf-8")
        with pytest.raises(PolicyLoadError, match="duplicate policy id"):
            load_policies(tmp_path)

    def test_empty_directory(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyLoadError, match="no policy files"):
            load_policies(tmp_path)

    def test_missing_path(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyLoadError, match="no such file"):
            load_policies(tmp_path / "missing.yaml")

    def test_error_names_the_file(self, tmp_path: Path) -> None:
        path = tmp_path / "broken.yaml"
        path.write_text("version: 1\npolicies: []", encoding="utf-8")
        with pytest.raises(PolicyLoadError, match=r"broken\.yaml"):
            load_policies(path)


class TestDefaultPolicies:
    def test_default_pack_loads(self, default_policies: PolicySet) -> None:
        ids = {policy.id for policy in default_policies.policies}
        assert {"ai_disclosure", "pii_disclosure", "opt_out_respected"} <= ids

    def test_every_default_policy_is_documented(
        self, default_policies: PolicySet
    ) -> None:
        for policy in default_policies.policies:
            assert len(policy.description) > 10
