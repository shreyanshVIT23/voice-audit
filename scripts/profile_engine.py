"""Profile the audit engine on real input: where does the CPU time go?

Usage::

    uv run python scripts/profile_engine.py data/sample/calls.jsonl [N] [TOP]

Audits the first N calls (default 10,000) in this process with cProfile and
prints the TOP (default 25) ``voice_audit`` functions by cumulative time.
In-process on purpose: worker processes would hide their time from cProfile.
cProfile roughly doubles run time, so read the shares, not the absolute times.
"""

import cProfile
import io
import pstats
import sys
from itertools import islice
from pathlib import Path

from voice_audit.ingest import read_raw_calls
from voice_audit.metrics import RunCollector
from voice_audit.policies import load_policies
from voice_audit.runner import audit_stream

DEFAULT_CALLS = 10_000
DEFAULT_TOP = 25
POLICIES = Path(__file__).resolve().parents[1] / "policies"


def profile(calls: Path, count: int, top: int) -> str:
    """Profile auditing ``count`` calls; return the formatted statistics."""
    policies = load_policies(POLICIES)
    collector = RunCollector({p.id: p.severity for p in policies.policies})
    profiler = cProfile.Profile()
    with profiler:
        for outcome in audit_stream(
            islice(read_raw_calls(calls), count), policies, workers=1
        ):
            collector.add(outcome)
    buffer = io.StringIO()
    stats = pstats.Stats(profiler, stream=buffer)
    stats.sort_stats(pstats.SortKey.CUMULATIVE).print_stats("voice_audit", top)
    return buffer.getvalue()


def main(argv: list[str]) -> None:
    """Command-line entry point."""
    count = int(argv[2]) if len(argv) > 2 else DEFAULT_CALLS  # noqa: PLR2004
    top = int(argv[3]) if len(argv) > 3 else DEFAULT_TOP  # noqa: PLR2004
    sys.stdout.write(profile(Path(argv[1]), count, top))


if __name__ == "__main__":
    main(sys.argv)
