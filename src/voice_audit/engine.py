"""The audit engine: runs every policy's detector over a call.

The engine is built once (policies validated, regexes compiled) and then
audits any number of calls. It holds no per-call state, so one instance can
be shared across threads or recreated in each worker process.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from voice_audit.detectors import Detector, NormalizedCall, build_detector
from voice_audit.models import AuditResult, Call, Violation
from voice_audit.policies import Policy, PolicySet


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    """A policy paired with its ready-to-run detector."""

    policy: Policy
    detector: Detector


class AuditEngine:
    """Audits calls against a fixed policy set."""

    def __init__(self, policies: PolicySet) -> None:
        """Compile every policy's detector up front."""
        self._compiled = tuple(
            CompiledPolicy(policy, build_detector(policy.detector))
            for policy in policies.policies
        )

    @property
    def policy_ids(self) -> tuple[str, ...]:
        """Ids of the loaded policies, in evaluation order."""
        return tuple(compiled.policy.id for compiled in self._compiled)

    def audit(self, call: Call) -> AuditResult:
        """Audit one call. Violations are ordered by policy, then by finding."""
        normalized = NormalizedCall.from_call(call)
        violations = tuple(
            Violation(
                policy_id=compiled.policy.id,
                severity=compiled.policy.severity,
                turn_index=finding.turn_index,
                evidence=finding.evidence,
                message=finding.message,
            )
            for compiled in self._compiled
            for finding in compiled.detector.detect(normalized)
        )
        return AuditResult(call_id=call.call_id, violations=violations)

    def audit_many(self, calls: Iterable[Call]) -> Iterator[AuditResult]:
        """Audit calls lazily, one result per call, in input order."""
        for call in calls:
            yield self.audit(call)
