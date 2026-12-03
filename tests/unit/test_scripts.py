"""Smoke tests for the helper scripts in scripts/ (not part of the package)."""

import importlib.util
import runpy
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "profile_engine.py"
SAMPLE = REPO_ROOT / "data" / "sample" / "calls.jsonl"


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("profile_engine", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_profile_reports_engine_functions() -> None:
    report = load_script().profile(SAMPLE, count=5, top=10)
    assert "cumulative" in report
    assert "engine.py" in report


@pytest.mark.parametrize("extra", [[], ["3"], ["3", "5"]])
def test_main_arguments(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: list[str],
) -> None:
    module = load_script()
    seen: list[tuple[int, int]] = []

    def fake_profile(calls: Path, count: int, top: int) -> str:
        assert calls == SAMPLE
        seen.append((count, top))
        return "report\n"

    monkeypatch.setattr(module, "profile", fake_profile)
    module.main(["profile_engine.py", str(SAMPLE), *extra])
    defaults = [module.DEFAULT_CALLS, module.DEFAULT_TOP]
    expected = [int(value) for value in extra] + defaults[len(extra) :]
    assert seen == [tuple(expected)]
    assert capsys.readouterr().out == "report\n"


def test_runs_as_script(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), str(SAMPLE), "2", "3"])
    runpy.run_path(str(SCRIPT), run_name="__main__")
    assert "voice_audit" in capsys.readouterr().out
