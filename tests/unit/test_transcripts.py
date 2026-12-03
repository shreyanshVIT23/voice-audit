from datetime import timedelta
from pathlib import Path

import pytest

from voice_audit.ingest import read_calls, read_ground_truth
from voice_audit.models import Call, Speaker
from voice_audit.transcripts import (
    MIN_TURN_MS,
    MS_PER_CHAR,
    TURN_GAP_MS,
    ScriptError,
    compile_scripts,
    parse_script_document,
    script_files,
    to_call,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
KNOWN = frozenset({"pii_disclosure", "ai_disclosure"})

GOOD = """
version: 1
calls:
  - id: c1
    expect: [pii_disclosure, ai_disclosure, pii_disclosure]
    tags: [t1]
    turns:
      - agent: "Hello there, this is a long first line."
      - customer: "Hi"
  - id: c2
    started_at: 2026-12-04T23:00:00+05:30
    dnc: true
    expect: []
    turns: []
"""


class TestParse:
    def test_good_document(self) -> None:
        document = parse_script_document(GOOD)
        assert [call.id for call in document.calls] == ["c1", "c2"]
        # An unquoted YAML timestamp is kept as text for the Call model to judge.
        assert document.calls[1].started_at.startswith("2026-12-04")

    @pytest.mark.parametrize(
        ("text", "message"),
        [
            ("version: [", "invalid YAML"),
            ("version: 2\ncalls: []", "version"),
            ("version: 1\ncalls: [{id: a, expect: [], turns: [], x: 1}]", "extra"),
            (
                "version: 1\ncalls: [{id: a, expect: [], turns: [{bot: hi}]}]",
                "turns",
            ),
            (
                "version: 1\ncalls: [{id: a, expect: [], turns: "
                "[{agent: a, customer: b}]}]",
                "turns",
            ),
            (
                "version: 1\ncalls: [{id: a, expect: [], turns: []}, "
                "{id: a, expect: [], turns: []}]",
                "duplicate call id",
            ),
            (
                "version: 1\ncalls: [{id: a, expect: [], turns: [], dnc: 2020-01-01}]",
                "unsupported YAML value of type date",
            ),
            ("version: 1\ncalls: !!set {a}", "unsupported YAML value"),
        ],
    )
    def test_bad_documents(self, text: str, message: str) -> None:
        with pytest.raises(ScriptError, match=message):
            parse_script_document(text, "s.yaml")


class TestToCall:
    def test_timings_labels_and_tags(self) -> None:
        script = parse_script_document(GOOD).calls[0]
        call, truth = to_call(script, ("author:x", "t1"))
        first, second = call.turns
        assert first.speaker is Speaker.AGENT
        assert first.start_ms == 0
        assert first.end_ms == MS_PER_CHAR * len(first.text)
        assert second.start_ms == first.end_ms + TURN_GAP_MS
        assert second.end_ms - second.start_ms == MIN_TURN_MS  # short line floor
        assert truth.expected == ("ai_disclosure", "pii_disclosure")
        assert truth.tags == ("t1", "author:x")  # order kept, no duplicates

    def test_metadata(self) -> None:
        call, truth = to_call(parse_script_document(GOOD).calls[1])
        assert call.customer_on_dnc is True
        assert call.turns == ()
        assert call.started_at.utcoffset() == timedelta(hours=5, minutes=30)
        assert truth.expected == ()


class TestCompile:
    def write(self, path: Path, text: str) -> Path:
        path.write_text(text, encoding="utf-8")
        return path

    def test_directory(self, tmp_path: Path) -> None:
        self.write(tmp_path / "b.yaml", GOOD)
        self.write(tmp_path / "ignored.txt", "x")
        pairs = compile_scripts(tmp_path, KNOWN, ("author:t",))
        assert [call.call_id for call, _ in pairs] == ["c1", "c2"]
        assert all("author:t" in truth.tags for _, truth in pairs)

    def test_unknown_policy_is_fatal(self, tmp_path: Path) -> None:
        path = self.write(tmp_path / "a.yaml", GOOD)
        with pytest.raises(ScriptError, match=r"call 'c1': unknown policy id\(s\)"):
            compile_scripts(path, frozenset({"ai_disclosure"}))

    def test_duplicate_across_files_is_fatal(self, tmp_path: Path) -> None:
        self.write(tmp_path / "a.yaml", GOOD)
        self.write(tmp_path / "b.yml", GOOD)
        with pytest.raises(ScriptError, match="duplicate call id across files"):
            compile_scripts(tmp_path, KNOWN)

    def test_naive_timestamp_is_fatal(self, tmp_path: Path) -> None:
        path = self.write(
            tmp_path / "a.yaml",
            "version: 1\ncalls: [{id: a, started_at: '2026-12-04T11:00:00', "
            "expect: [], turns: []}]",
        )
        with pytest.raises(ScriptError, match="call 'a'"):
            compile_scripts(path, KNOWN)

    def test_missing_and_empty(self, tmp_path: Path) -> None:
        with pytest.raises(ScriptError, match="no such file"):
            script_files(tmp_path / "nope.yaml")
        with pytest.raises(ScriptError, match="no script files"):
            script_files(tmp_path)


@pytest.mark.parametrize(
    ("source", "calls", "labels", "extra_tags"),
    [
        (
            "data/holdout/src/claude.yaml",
            "data/holdout/calls/claude.jsonl",
            "data/holdout/labels/claude.jsonl",
            ("author:claude",),
        ),
        (
            "data/holdout/src/user.yaml",
            "data/holdout/calls/user.jsonl",
            "data/holdout/labels/user.jsonl",
            ("author:user",),
        ),
        ("data/dev/src/dev.yaml", "data/dev/calls.jsonl", "data/dev/labels.jsonl", ()),
    ],
)
def test_committed_datasets_match_their_scripts(
    default_policy_ids: frozenset[str],
    source: str,
    calls: str,
    labels: str,
    extra_tags: tuple[str, ...],
) -> None:
    """The compiled JSONL in the repo must be exactly what the scripts produce."""
    pairs = compile_scripts(REPO_ROOT / source, default_policy_ids, extra_tags)
    committed = [r for r in read_calls(REPO_ROOT / calls) if isinstance(r, Call)]
    assert committed == [call for call, _ in pairs]
    assert read_ground_truth(REPO_ROOT / labels) == {t.call_id: t for _, t in pairs}
