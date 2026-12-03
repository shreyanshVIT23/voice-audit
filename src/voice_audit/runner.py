"""Order-preserving, bounded-memory parallel audit runner.

Design points (each defended in SUBMISSION.md):

* **Bounded in flight.** ``Executor.map`` in Python 3.12 submits every chunk
  before yielding anything, so memory grows with the input. Here at most
  ``max_in_flight`` chunks are outstanding: submit, collect the oldest in
  order, refill. Memory is O(max_in_flight * chunksize) for any input size,
  and results stream out while input is still being read.
* **Engine built once per worker** in the pool ``initializer``; tasks carry
  only calls, never the compiled engine.
* **Two latencies.** *Service time* is measured inside the worker around
  ``engine.audit``; *end-to-end* time is measured in the parent from chunk
  submission to collection, so it includes queueing and inter-process copies.
* **Fail loudly.** A detector exception or a dead worker propagates instead
  of silently dropping calls: an auditor must never under-report.
* ``workers=1`` runs in-process with no pool: lowest latency, used for
  streaming from stdin and as the reference for the 1-vs-N equality test.
"""

import os
import platform
import sys
import time
from collections import deque
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import Future, ProcessPoolExecutor
from dataclasses import dataclass
from itertools import batched
from typing import Final

from voice_audit.engine import AuditEngine
from voice_audit.ingest import RawRecord, RecordError, parse_record
from voice_audit.models import AuditResult, Call
from voice_audit.policies import PolicySet

MAX_DEFAULT_WORKERS: Final = 4
DEFAULT_CHUNKSIZE: Final = 64


@dataclass(frozen=True, slots=True)
class Audited:
    """One audited call with its timings in nanoseconds."""

    result: AuditResult
    service_ns: int
    end_to_end_ns: int


Outcome = Audited | RecordError
#: What the runner accepts: parsed calls, raw lines (parsed in the worker), errors.
AuditInput = Call | RawRecord | RecordError
_WorkerOutcome = tuple[AuditResult, int] | RecordError

#: Per-process engine, set by :func:`init_worker` (one per worker process).
_STATE: dict[str, AuditEngine] = {}


def available_cpus() -> int:
    """CPUs this process may run on.

    Uses scheduler affinity where the OS has it (Linux: honours ``taskset``
    and Docker ``--cpuset-cpus``), otherwise the logical CPU count. Neither
    sees a CFS quota such as ``docker --cpus=2``; pass ``--workers`` then.
    """
    affinity = getattr(os, "sched_getaffinity", None)
    if affinity is not None:
        return max(1, len(affinity(0)))
    return max(1, os.cpu_count() or 1)


def default_workers() -> int:
    """A conservative default: available CPUs, capped at 4."""
    return min(MAX_DEFAULT_WORKERS, available_cpus())


def describe_environment(workers: int) -> dict[str, str]:
    """Environment parameters to publish next to every benchmark.

    Avoids ``platform.platform()`` and ``platform.processor()``: on Linux they
    run ``uname -p`` in a child process, and that fork would be counted as
    a "worker" in the peak-memory figures (``RUSAGE_CHILDREN``).
    """
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "logical_cpus": str(os.cpu_count()),
        "available_cpus": str(available_cpus()),
        "workers": str(workers),
    }


def init_worker(policies: PolicySet) -> None:
    """Pool initializer: compile the engine once in this process."""
    _STATE["engine"] = AuditEngine(policies)


def audit_chunk(records: Sequence[AuditInput]) -> list[_WorkerOutcome]:
    """Audit a chunk in a worker, timing each call; errors pass through.

    Raw lines are parsed here, in the worker, so parsing runs in parallel.
    Service time covers only the engine, not parsing.
    """
    engine = _STATE["engine"]
    outcomes: list[_WorkerOutcome] = []
    for item in records:
        record = parse_record(item, Call) if isinstance(item, RawRecord) else item
        if isinstance(record, RecordError):
            outcomes.append(record)
            continue
        started = time.perf_counter_ns()
        result = engine.audit(record)
        outcomes.append((result, time.perf_counter_ns() - started))
    return outcomes


def _to_outcomes(raw: list[_WorkerOutcome], end_to_end_ns: int) -> Iterator[Outcome]:
    for item in raw:
        if isinstance(item, RecordError):
            yield item
        else:
            result, service_ns = item
            yield Audited(result, service_ns, end_to_end_ns)


def _audit_in_process(
    records: Iterable[AuditInput], policies: PolicySet
) -> Iterator[Outcome]:
    init_worker(policies)
    for record in records:
        started = time.perf_counter_ns()
        raw = audit_chunk((record,))
        yield from _to_outcomes(raw, time.perf_counter_ns() - started)


def _audit_in_pool(
    records: Iterable[AuditInput],
    policies: PolicySet,
    workers: int,
    chunksize: int,
    max_in_flight: int,
) -> Iterator[Outcome]:
    pending: deque[tuple[Future[list[_WorkerOutcome]], int]] = deque()
    with ProcessPoolExecutor(
        max_workers=workers, initializer=init_worker, initargs=(policies,)
    ) as pool:

        def collect_oldest() -> Iterator[Outcome]:
            future, submitted = pending.popleft()
            raw = future.result()
            yield from _to_outcomes(raw, time.perf_counter_ns() - submitted)

        for chunk in batched(records, chunksize):
            pending.append((pool.submit(audit_chunk, chunk), time.perf_counter_ns()))
            if len(pending) >= max_in_flight:
                yield from collect_oldest()
        while pending:
            yield from collect_oldest()


def audit_stream(
    records: Iterable[AuditInput],
    policies: PolicySet,
    *,
    workers: int = 1,
    chunksize: int = DEFAULT_CHUNKSIZE,
    max_in_flight: int | None = None,
) -> Iterator[Outcome]:
    """Audit records lazily: exactly one outcome per record, in input order.

    ``max_in_flight`` defaults to ``2 * workers`` chunks, which keeps every
    worker busy while the parent collects results.
    """
    if workers < 1:
        msg = f"workers must be >= 1, got {workers}"
        raise ValueError(msg)
    if chunksize < 1:
        msg = f"chunksize must be >= 1, got {chunksize}"
        raise ValueError(msg)
    in_flight = max_in_flight if max_in_flight is not None else 2 * workers
    if in_flight < 1:
        msg = f"max_in_flight must be >= 1, got {in_flight}"
        raise ValueError(msg)
    if workers == 1:
        return _audit_in_process(records, policies)
    return _audit_in_pool(records, policies, workers, chunksize, in_flight)
