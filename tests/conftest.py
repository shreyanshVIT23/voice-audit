"""Shared test configuration and fixtures.

Hypothesis picks the built-in ``ci`` profile automatically when the ``CI``
environment variable is set (derandomized, no deadline, no example database).
We strengthen it with more examples; locally the default profile is used.

Fixtures used by ``@given`` tests are session-scoped: Hypothesis rejects
function-scoped fixtures because they are not reset between examples.
"""

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import settings

from voice_audit.engine import AuditEngine
from voice_audit.models import Call, Speaker, Turn
from voice_audit.policies import PolicySet, load_policies

settings.register_profile("ci", settings.get_profile("ci"), max_examples=500)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICIES = REPO_ROOT / "policies" / "default.yaml"
#: 11:00 IST, inside the permitted calling window.
DEFAULT_START = datetime(2026, 12, 3, 5, 30, tzinfo=UTC)

CallFactory = Callable[..., Call]


def build_call(
    turns: Sequence[tuple[Speaker, str]],
    *,
    call_id: str = "call-1",
    started_at: datetime = DEFAULT_START,
    dnc: bool = False,
) -> Call:
    """Build a valid call: turns are 1 s apart and indexed in order."""
    return Call(
        call_id=call_id,
        started_at=started_at,
        customer_on_dnc=dnc,
        turns=tuple(
            Turn(
                index=i,
                speaker=speaker,
                text=text,
                start_ms=i * 1000,
                end_ms=i * 1000 + 900,
            )
            for i, (speaker, text) in enumerate(turns)
        ),
    )


@pytest.fixture(scope="session")
def make_call() -> CallFactory:
    """Factory fixture for calls (see :func:`build_call`)."""
    return build_call


@pytest.fixture(scope="session")
def default_policies() -> PolicySet:
    """The shipped default policy pack."""
    return load_policies(DEFAULT_POLICIES)


@pytest.fixture(scope="session")
def default_policy_ids(default_policies: PolicySet) -> frozenset[str]:
    """Ids of the shipped policies."""
    return frozenset(policy.id for policy in default_policies.policies)


@pytest.fixture(scope="session")
def engine(default_policies: PolicySet) -> AuditEngine:
    """An engine loaded with the default policy pack."""
    return AuditEngine(default_policies)
