import json
import runpy
import sys
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from voice_audit import cli
from voice_audit.cli import EXIT_OK, EXIT_USAGE, EXIT_VIOLATIONS, app
from voice_audit.models import AuditResult
from voice_audit.policies import load_policies, policy_digest

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICIES = REPO_ROOT / "policies"

runner = CliRunner()


def run(*args: str, stdin: bytes | None = None) -> tuple[int, str, str]:
    result = runner.invoke(app, list(args), input=stdin)
    if result.exception and not isinstance(result.exception, SystemExit):
        raise result.exception
    return result.exit_code, result.stdout, result.stderr


@pytest.fixture
def dataset(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    code, _, err = run("generate", "--count", "40", "--seed", "3", "--out", str(data))
    assert code == EXIT_OK, err
    return data


class TestGenerate:
    def test_writes_calls_and_labels(self, dataset: Path) -> None:
        calls = (dataset / "calls.jsonl").read_text(encoding="utf-8").splitlines()
        labels = (dataset / "labels.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(calls) == len(labels) == 40
        assert json.loads(calls[0])["call_id"] == json.loads(labels[0])["call_id"]

    def test_stdout(self) -> None:
        code, out, _ = run("generate", "--count", "3", "--out", "-")
        assert code == EXIT_OK
        assert len(out.splitlines()) == 3

    def test_negative_count_rejected(self) -> None:
        code, _, _ = run("generate", "--count", "-1")
        assert code == EXIT_USAGE


class TestAudit:
    def test_directory_output_with_labels(self, dataset: Path, tmp_path: Path) -> None:
        out = tmp_path / "out"
        code, stdout, _ = run(
            "audit",
            "--input",
            str(dataset / "calls.jsonl"),
            "--policies",
            str(POLICIES),
            "--labels",
            str(dataset / "labels.jsonl"),
            "--out",
            str(out),
            "--workers",
            "1",
        )
        assert code == EXIT_OK
        assert "40 calls audited" in stdout
        assert "accuracy vs labels" in stdout
        results = (out / "results.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(results) == 40
        AuditResult.model_validate_json(results[0])
        summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        assert summary["calls_audited"] == 40
        assert summary["evaluation"]["labelled_calls"] == 40

    def test_stdin_to_stdout_streaming(self, dataset: Path) -> None:
        payload = (dataset / "calls.jsonl").read_bytes() + b"not json\n"
        code, stdout, stderr = run(
            "audit",
            "--input",
            "-",
            "--out",
            "-",
            "--policies",
            str(POLICIES),
            stdin=payload,
        )
        assert code == EXIT_OK
        lines = stdout.splitlines()
        assert len(lines) == 40  # results only; the summary goes to stderr
        assert "1 worker(s)" in stderr
        assert "record errors: 1" in stderr

    def test_fail_on_gate(self, dataset: Path, tmp_path: Path) -> None:
        args = ["audit", "-i", str(dataset), "--policies", str(POLICIES)]
        args += ["--out", str(tmp_path / "o"), "--workers", "1"]
        code, _, _ = run(*args, "--fail-on", "low")
        assert code == EXIT_VIOLATIONS
        code, _, _ = run(*args, "--fail-on", "never")
        assert code == EXIT_OK

    def test_fail_on_not_triggered_by_clean_calls(self, tmp_path: Path) -> None:
        clean = tmp_path / "clean.jsonl"
        clean.write_text(
            '{"call_id":"c","started_at":"2026-12-03T11:00:00+05:30","turns":[]}\n',
            encoding="utf-8",
        )
        args = ["audit", "-i", str(clean), "--policies", str(POLICIES)]
        code, _, _ = run(*args, "--out", str(tmp_path / "o"), "--fail-on", "low")
        assert code == EXIT_OK

    def test_nothing_readable_is_a_usage_error(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.jsonl"
        bad.write_text('{"id": 1, "transcript": "hi"}\nnot json\n', encoding="utf-8")
        args = ["audit", "-i", str(bad), "--policies", str(POLICIES)]
        code, _, err = run(*args, "--out", str(tmp_path / "o"))
        assert code == EXIT_USAGE
        assert "none of 2 record(s)" in err
        assert "voice-audit schema" in err

    def test_summary_records_policy_digest(self, dataset: Path, tmp_path: Path) -> None:
        out = tmp_path / "o"
        args = ["audit", "-i", str(dataset), "--policies", str(POLICIES)]
        code, stdout, _ = run(*args, "--out", str(out), "--workers", "1")
        assert code == EXIT_OK
        summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        expected = policy_digest(load_policies(POLICIES))
        assert summary["policy_digest"] == expected
        assert summary["policy_count"] == 12
        assert f"digest {expected[:16]}" in stdout
        page = (out / "report.html").read_text(encoding="utf-8")
        assert expected in page
        assert "Voice-agent safety audit" in page

    @pytest.mark.parametrize(
        ("args", "message"),
        [
            (["-i", "missing.jsonl"], "no such file"),
            (["-i", "-", "--policies", "missing.yaml"], "no such file"),
            (["-i", "-", "--labels", "missing.jsonl"], "no such file"),
        ],
    )
    def test_usage_errors(self, args: list[str], message: str) -> None:
        code, _, err = run("audit", *args, stdin=b"")
        assert code == EXIT_USAGE
        assert message in err


class TestCompile:
    SCRIPT = (
        "version: 1\ncalls:\n  - id: s1\n    expect: [pii_disclosure]\n"
        "    turns:\n      - agent: 'Your number is 98765 43210.'\n"
    )

    def test_compiles_calls_and_labels(self, tmp_path: Path) -> None:
        script = tmp_path / "s.yaml"
        script.write_text(self.SCRIPT, encoding="utf-8")
        calls, labels = tmp_path / "c.jsonl", tmp_path / "l.jsonl"
        args = ["compile", "-s", str(script), "--policies", str(POLICIES)]
        args += ["--calls-out", str(calls), "--labels-out", str(labels)]
        code, _, err = run(*args, "--tag", "author:t", "--tag", "x")
        assert code == EXIT_OK, err
        assert "compiled 1 calls" in err
        label = json.loads(labels.read_text(encoding="utf-8"))
        assert label["tags"] == ["author:t", "x"]
        assert json.loads(calls.read_text(encoding="utf-8"))["call_id"] == "s1"

    def test_invalid_script_is_usage_error(self, tmp_path: Path) -> None:
        script = tmp_path / "s.yaml"
        script.write_text(self.SCRIPT.replace("pii_disclosure", "nope"), "utf-8")
        args = ["compile", "-s", str(script), "--policies", str(POLICIES)]
        args += [
            "--calls-out",
            str(tmp_path / "c"),
            "--labels-out",
            str(tmp_path / "l"),
        ]
        code, _, err = run(*args)
        assert code == EXIT_USAGE
        assert "unknown policy id" in err


class TestCompare:
    def test_table_from_summaries(self, dataset: Path, tmp_path: Path) -> None:
        base = [
            "audit",
            "-i",
            str(dataset / "calls.jsonl"),
            "--policies",
            str(POLICIES),
        ]
        run(
            *base,
            "--labels",
            str(dataset / "labels.jsonl"),
            "--out",
            str(tmp_path / "w1"),
            "--workers",
            "1",
        )
        run(*base, "--out", str(tmp_path / "w2"), "--workers", "2")
        code, stdout, _ = run(
            "compare",
            str(tmp_path / "w1" / "summary.json"),
            str(tmp_path / "w2" / "summary.json"),
        )
        assert code == EXIT_OK
        header, rule, first, second = stdout.strip().splitlines()
        assert header.startswith("| run | calls | workers |")
        assert rule.count("---") == header.count("|") - 1
        assert first.startswith("| w1 | 40 | 1 |")
        assert second.startswith("| w2 | 40 | 2 |")
        assert second.endswith("| n/a |")  # no labels, no F1

    def test_unreadable_summary(self, tmp_path: Path) -> None:
        bad = tmp_path / "x" / "summary.json"
        bad.parent.mkdir()
        bad.write_text("{}", encoding="utf-8")
        code, _, err = run("compare", str(bad), str(tmp_path / "missing.json"))
        assert code == EXIT_USAGE
        assert "summary.json" in err


class TestUnwritableOutput:
    """Output problems are a clean usage error (exit 2), never a traceback."""

    @staticmethod
    def blocker(tmp_path: Path) -> Path:
        """A regular file standing where a directory is needed."""
        path = tmp_path / "blocker"
        path.write_text("", encoding="utf-8")
        return path / "sub"

    def test_audit_output_dir_not_creatable(
        self, dataset: Path, tmp_path: Path
    ) -> None:
        target = self.blocker(tmp_path)
        args = ["audit", "-i", str(dataset), "--policies", str(POLICIES)]
        code, _, err = run(*args, "--out", str(target), "--workers", "1")
        assert code == EXIT_USAGE
        assert err.startswith("error: cannot write")
        assert "results.jsonl" in err
        assert "--user" not in err  # not a permission problem: no Docker hint
        assert not (tmp_path / "blocker").is_dir()

    def test_permission_denied_gives_docker_hint(
        self, dataset: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def denied(*_: object, **__: object) -> None:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(Path, "mkdir", denied)
        args = ["audit", "-i", str(dataset), "--policies", str(POLICIES)]
        code, _, err = run(*args, "--out", str(tmp_path / "o"), "--workers", "1")
        assert code == EXIT_USAGE
        assert "Permission denied" in err
        assert '--user "$(id -u):$(id -g)"' in err
        assert "Traceback" not in err

    def test_summary_write_failure(
        self, dataset: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def full(*_: object, **__: object) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(Path, "write_text", full)
        args = ["audit", "-i", str(dataset), "--policies", str(POLICIES)]
        code, _, err = run(*args, "--out", str(tmp_path / "o"), "--workers", "1")
        assert code == EXIT_USAGE
        assert "summary.json: No space left on device" in err

    def test_generate(self, tmp_path: Path) -> None:
        target = self.blocker(tmp_path)
        code, _, err = run("generate", "--count", "2", "--out", str(target))
        assert code == EXIT_USAGE
        assert err.startswith("error: cannot write")

    def test_compile(self, tmp_path: Path) -> None:
        script = tmp_path / "s.yaml"
        script.write_text(TestCompile.SCRIPT, encoding="utf-8")
        target = self.blocker(tmp_path) / "c.jsonl"
        args = ["compile", "-s", str(script), "--policies", str(POLICIES)]
        args += ["--calls-out", str(target), "--labels-out", str(tmp_path / "l")]
        code, _, err = run(*args)
        assert code == EXIT_USAGE
        assert "c.jsonl" in err

    def test_message_without_strerror(self) -> None:
        with pytest.raises(typer.Exit) as caught:
            raise cli._cannot_write(Path("x"), OSError("disk gone"))
        assert caught.value.exit_code == EXIT_USAGE


def test_schema_command() -> None:
    code, stdout, _ = run("schema")
    assert code == EXIT_OK
    schema = json.loads(stdout)
    assert schema["title"] == "Call"
    assert {"call_id", "started_at", "turns"} <= set(schema["required"])


class TestDemo:
    def test_demo(self, dataset: Path, tmp_path: Path) -> None:
        code, stdout, _ = run(
            "demo",
            "--data",
            str(dataset),
            "--policies",
            str(POLICIES),
            "--out",
            str(tmp_path / "out"),
            "--workers",
            "1",
        )
        assert code == EXIT_OK
        assert "accuracy vs labels (40 labelled calls" in stdout
        assert (tmp_path / "out" / "summary.json").is_file()


def test_python_dash_m_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["voice-audit", "--help"])
    with pytest.raises(SystemExit) as caught:
        runpy.run_module("voice_audit", run_name="__main__")
    assert caught.value.code == EXIT_OK
