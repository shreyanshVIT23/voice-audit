import io
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from voice_audit import ingest
from voice_audit.ingest import (
    IngestError,
    RawRecord,
    RecordError,
    jsonl_files,
    parse_record,
    read_call_stream,
    read_calls,
    read_ground_truth,
    read_raw_calls,
    read_raw_stream,
    summarize_validation_error,
    write_jsonl,
    write_jsonl_stream,
)
from voice_audit.models import Call, GroundTruth, Speaker, Turn

START = datetime(2026, 12, 3, 5, 30, tzinfo=UTC)


def call(call_id: str) -> Call:
    return Call(
        call_id=call_id,
        started_at=START,
        turns=(Turn(index=0, speaker=Speaker.AGENT, text="hi", start_ms=0, end_ms=5),),
    )


class TestJsonlFiles:
    def test_single_file(self, tmp_path: Path) -> None:
        path = tmp_path / "x.jsonl"
        path.write_text("", encoding="utf-8")
        assert jsonl_files(path) == [path]

    def test_directory_sorted_and_filtered(self, tmp_path: Path) -> None:
        for name in ("b.jsonl", "a.jsonl", "c.json"):
            (tmp_path / name).write_text("", encoding="utf-8")
        (tmp_path / "d.jsonl").mkdir()
        assert [p.name for p in jsonl_files(tmp_path)] == ["a.jsonl", "b.jsonl"]

    def test_empty_directory(self, tmp_path: Path) -> None:
        with pytest.raises(IngestError, match=r"no \.jsonl files"):
            jsonl_files(tmp_path)

    def test_missing(self, tmp_path: Path) -> None:
        with pytest.raises(IngestError, match="no such file"):
            jsonl_files(tmp_path / "nope.jsonl")


class TestReadCalls:
    def test_round_trip(self, tmp_path: Path) -> None:
        path = tmp_path / "calls.jsonl"
        calls = [call("a"), call("b")]
        assert write_jsonl(path, calls) == 2
        assert list(read_calls(path)) == calls

    def test_bad_lines_become_errors_and_reading_continues(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "calls.jsonl"
        good = call("ok").model_dump_json()
        path.write_text(
            f"{good}\n\nnot json\n"
            '{"call_id": "x", "started_at": "2026-12-03T00:00:00Z", '
            '"turns": "nope"}\n'
            f"{good}\n",
            encoding="utf-8",
        )
        records = list(read_calls(path))
        assert [type(r) for r in records] == [Call, RecordError, RecordError, Call]
        not_json, bad_turns = records[1], records[2]
        assert isinstance(not_json, RecordError)
        assert isinstance(bad_turns, RecordError)
        assert not_json.line == 3  # blank line 2 is skipped, numbering is not
        assert "Invalid JSON" in not_json.error
        assert bad_turns.error.startswith("turns:")

    def test_foreign_metadata_is_ignored(self, tmp_path: Path) -> None:
        path = tmp_path / "calls.jsonl"
        path.write_text(
            '{"call_id": "x", "started_at": "2026-12-03T00:00:00Z", '
            '"agent_id": "bot-7", "turns": [{"index": 0, "speaker": "agent", '
            '"text": "hi", "start_ms": 0, "end_ms": 5, "confidence": 0.93}]}\n',
            encoding="utf-8",
        )
        (record,) = read_calls(path)
        assert isinstance(record, Call)
        assert record.turns[0].text == "hi"

    def test_oversized_record_rejected_unparsed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ingest, "MAX_RECORD_BYTES", 10)
        path = tmp_path / "calls.jsonl"
        write_jsonl(path, [call("a")])
        (record,) = read_calls(path)
        assert isinstance(record, RecordError)
        assert "exceeds 10 bytes" in record.error

    def test_directory_of_files(self, tmp_path: Path) -> None:
        write_jsonl(tmp_path / "2.jsonl", [call("b")])
        write_jsonl(tmp_path / "1.jsonl", [call("a")])
        ids = [r.call_id for r in read_calls(tmp_path) if isinstance(r, Call)]
        assert ids == ["a", "b"]


class TestReadGroundTruth:
    def test_keyed_by_call_id(self, tmp_path: Path) -> None:
        labels = [
            GroundTruth(call_id="a", expected=("x",)),
            GroundTruth(call_id="b", expected=()),
        ]
        write_jsonl(tmp_path / "labels.jsonl", labels)
        loaded = read_ground_truth(tmp_path / "labels.jsonl")
        assert loaded == {"a": labels[0], "b": labels[1]}

    def test_invalid_label_is_fatal(self, tmp_path: Path) -> None:
        path = tmp_path / "labels.jsonl"
        path.write_text('{"call_id": "a"}\n', encoding="utf-8")
        with pytest.raises(IngestError, match=r"labels\.jsonl:1: expected"):
            read_ground_truth(path)

    def test_duplicate_label_is_fatal(self, tmp_path: Path) -> None:
        label = GroundTruth(call_id="a", expected=())
        write_jsonl(tmp_path / "labels.jsonl", [label, label])
        with pytest.raises(IngestError, match="duplicate label"):
            read_ground_truth(tmp_path / "labels.jsonl")


class TestSummarizeValidationError:
    def test_single_error(self) -> None:
        with pytest.raises(ValidationError) as caught:
            GroundTruth.model_validate_json('{"call_id": "", "expected": []}')
        assert summarize_validation_error(caught.value).startswith("call_id:")

    def test_multiple_errors_are_counted(self) -> None:
        with pytest.raises(ValidationError) as caught:
            GroundTruth.model_validate_json("{}")
        assert summarize_validation_error(caught.value).endswith("(+1 more)")

    def test_root_error_location(self) -> None:
        with pytest.raises(ValidationError) as caught:
            GroundTruth.model_validate_json("[]")
        assert summarize_validation_error(caught.value).startswith("<record>:")


class TestRawRecords:
    def test_parse_record(self) -> None:
        good = RawRecord("f", 1, call("a").model_dump_json().encode())
        assert parse_record(good, Call) == call("a")
        for data, message in [(b"{oops", "Invalid JSON"), (b"{}", "call_id")]:
            error = parse_record(RawRecord("f", 7, data), Call)
            assert isinstance(error, RecordError)
            assert (error.source, error.line) == ("f", 7)
            assert message in error.error

    def test_read_raw_calls_matches_read_calls(self, tmp_path: Path) -> None:
        path = tmp_path / "c.jsonl"
        path.write_text(
            call("a").model_dump_json()
            + "\n\nnot json\n"
            + call("b").model_dump_json(),
            encoding="utf-8",
        )
        parsed = [
            r if isinstance(r, RecordError) else parse_record(r, Call)
            for r in read_raw_calls(path)
        ]
        assert parsed == list(read_calls(path))
        assert [r.line for r in read_raw_calls(path)] == [1, 3, 4]


class TestStreams:
    def test_read_call_stream(self) -> None:
        payload = (call("a").model_dump_json() + "\n\n{oops\n").encode()
        records = list(read_call_stream(io.BytesIO(payload), source="pipe"))
        assert isinstance(records[0], Call)
        assert isinstance(records[1], RecordError)
        assert records[1].source == "pipe"
        assert records[1].line == 3

    def test_read_raw_stream_defers_parsing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ingest, "MAX_RECORD_BYTES", 20)
        payload = b"{oops}\n\n" + b"x" * 30 + b"\n"
        first, second = read_raw_stream(io.BytesIO(payload), source="pipe")
        assert first == RawRecord("pipe", 1, b"{oops}\n")  # not parsed yet
        assert isinstance(second, RecordError)
        assert (second.line, second.error) == (3, "record exceeds 20 bytes")

    def test_write_stream_flushes_each_record(self) -> None:
        class CountingBuffer(io.StringIO):
            flushes = 0

            def flush(self) -> None:
                self.flushes += 1
                super().flush()

        buffer = CountingBuffer()
        assert write_jsonl_stream(buffer, [call("a"), call("b")], flush=True) == 2
        assert buffer.flushes == 2
        assert buffer.getvalue().count("\n") == 2


class TestWriteJsonl:
    def test_creates_parent_directories(self, tmp_path: Path) -> None:
        path = tmp_path / "deep" / "er" / "out.jsonl"
        assert write_jsonl(path, []) == 0
        assert path.read_text(encoding="utf-8") == ""

    def test_one_line_per_record_with_lf(self, tmp_path: Path) -> None:
        path = tmp_path / "out.jsonl"
        write_jsonl(path, [call("a"), call("b")])
        assert path.read_bytes().count(b"\n") == 2
        assert b"\r\n" not in path.read_bytes()
