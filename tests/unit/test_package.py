from importlib.metadata import version

import voice_audit


def test_version_matches_distribution_metadata() -> None:
    assert voice_audit.__version__ == version("voice-audit")
