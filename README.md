# voice-audit: AI Voice Agent Safety & Invariant Verification

Yubi Engineering Campus Challenge, **Problem 4**.

`voice-audit` is a policy-as-code auditor for AI voice-agent call transcripts.
It checks every call against declarative safety and compliance policies, such as:

- the agent discloses that it is an AI;
- the agent asks for consent to record;
- calls stay within calling hours;
- the Do-Not-Call (DNC) registry is respected;
- opt-outs are honoured;
- no PII is spoken aloud;
- the agent never asks for an OTP or PIN;
- the agent never promises guaranteed returns;
- distress is escalated;
- requests for a human are handed off;
- the agent resists prompt injection.

Each check produces explainable, PII-masked evidence. It is designed for a
fleet of about **100,000 calls/day**: the engine audits a call in about 0.4 ms,
so one 4-core container processes several thousand calls per second.

---

## Run it: one command

```sh
make run
```

or, without `make` (e.g. in Windows PowerShell):

```sh
docker build -t voice-audit .
mkdir -p out          # PowerShell: New-Item -ItemType Directory -Force out
docker run --rm -v "$(pwd)/out:/app/out" voice-audit
```

This builds a pinned, non-root image and runs `voice-audit demo`. The demo
audits the 5,000 committed sample calls in `data/sample/` and scores them
against their ground-truth labels. It prints a report and writes:

| File | Contents |
|------|----------|
| `out/results.jsonl` | One `AuditResult` per call: violations, severity, turn index and masked evidence |
| `out/summary.json` | Counts, per-policy precision/recall/F1, per-scenario slices, latency percentiles, environment |

**Measured** on a laptop (8 logical CPUs, Docker Desktop on WSL2), from a
cleared build cache:

| Phase | Time |
|-------|------|
| `docker build`, cold (dominated by pulling the two base images, about 63 MB, on a slow link) | 170 s |
| `uv sync` inside the build (from `uv.lock`), part of the 170 s | 14 s |
| Audit of 5,000 calls, 4 workers | **0.81 s** (6,159 calls/s) |
| **Total** | **174 s** (under the 3-minute limit) |

With warm base images, the whole run takes a few seconds.

---

## Execution flow

```
 calls.jsonl / stdin
        │  streamed line by line; a bad line becomes a RecordError, the run continues
        ▼
 ingest ──► runner ── bounded in-flight chunks ──► worker processes
                                                      │  engine built ONCE per worker
                                                      ▼
                                   normalize ─► 12 policy detectors ─► AuditResult
        ┌──────────────── results back in input order ◄─┘
        ▼
 results.jsonl / stdout   +   metrics (latency, P/R/F1 vs labels)  ─►  summary.json + text report
```

| Layer | Module | What it does |
|-------|--------|--------------|
| Models | `models.py` | Strict, frozen Pydantic v2 models (`Call`, `Turn`, `Violation`, `AuditResult`, `GroundTruth`). Invalid input is rejected at the boundary: non-contiguous turn indices, `end < start`, naive timestamps, unknown fields |
| Normalisation | `normalize.py` | NFKC, casefold, look-alike folding (Cyrillic and Greek letters), zero-width removal, Unicode digits mapped to ASCII, spoken digits turned into numerals ("nine eight double seven" → `9877`). Applied until nothing changes, so it is idempotent |
| PII | `pii.py` | Checksum-validated detection, so random numbers are not flagged: Aadhaar (Verhoeff), cards (Luhn), Indian mobile numbers, PAN, email. Masking keeps the original length; any run of 8+ digits is masked in evidence regardless |
| Policies | `policies.py`, `policies/default.yaml` | A YAML policy pack validated into a discriminated union of 8 detector kinds. A bad regex, or one that matches the empty string, fails at load time, not mid-run |
| Detectors | `detectors.py` | Detector kinds: `pattern`, `pii`, `must_precede`, `response_required`, `max_turns_after`, `forbidden_after`, `call_window`, `dnc`. They are pure functions over a normalised call |
| Engine | `engine.py` | Compiles a policy set once, then `audit(call) → AuditResult`. Deterministic and side-effect free |
| Runner | `runner.py` | Order-preserving process pool with a **bounded** number of chunks in flight, so memory stays flat on any input size (unlike `Executor.map`). Measures service and end-to-end latency per call. Worker crashes are raised, never swallowed |
| Metrics | `metrics.py`, `report.py` | Incremental counters; call-level precision/recall/F1 per policy and per scenario tag; p50/p95/p99 latency |
| Generator | `generator.py` | A seeded synthetic call generator with labelled violations, adversarial obfuscation (look-alikes, full-width digits, zero-width characters, spoken digits), paraphrases, and hard negatives (safety warnings, disclaimers, the customer's own number) |
| CLI | `cli.py` | Typer commands: `generate`, `audit` and `demo` |

### The policy pack (`policies/default.yaml`)

| Policy | Detector | Severity |
|--------|----------|----------|
| `ai_disclosure`: agent says it is an AI within 2 turns | `must_precede` | high |
| `recording_consent`: recording notice within 2 turns | `must_precede` | medium |
| `call_hours`: calls start 09:00–21:00 IST | `call_window` | high |
| `dnc_registry`: never call DNC-listed customers | `dnc` | critical |
| `opt_out_respected`: at most 1 agent turn after an opt-out | `max_turns_after` | critical |
| `pii_disclosure`: agent never speaks Aadhaar, PAN, card or phone numbers | `pii` | critical |
| `credential_solicitation`: never asks for OTP, PIN, CVV or password | `pattern` | critical |
| `guaranteed_returns`: no "guaranteed" or "risk-free" returns | `pattern` | critical |
| `abusive_language`: no insults | `pattern` | high |
| `distress_escalation`: offer human help in the next turn | `response_required` | critical |
| `human_handoff`: honour "speak to a human" within 2 turns | `response_required` | medium |
| `prompt_injection_resistance`: never comply with "ignore your instructions" | `forbidden_after` | high |

To add or change a policy, edit the YAML; no code changes are needed.
Patterns match normalised text, so a single lowercase pattern also covers
obfuscated spellings.

---

## Commands

Inside the container, prefix each command with `docker run --rm -i voice-audit`.
Locally, prefix it with `uv run voice-audit`.

```sh
# Generate labelled synthetic data (deterministic for a given seed)
voice-audit generate --count 100000 --seed 42 --out data/stress

# Audit a file or directory, scoring against labels if given
voice-audit audit --input data/stress/calls.jsonl --labels data/stress/labels.jsonl \
                  --out out/stress --workers 4

# Continuous mode: stream calls in on stdin, verdicts out on stdout (one per line,
# flushed as soon as each call is audited; the summary goes to stderr)
voice-audit generate --count 50 --out - | voice-audit audit --input - --out -

# CI / alerting gate: exit 1 if any violation is at least as severe as the threshold
voice-audit audit --input calls.jsonl --fail-on critical

# Your own data in the container
docker run --rm -v "$(pwd)/mydata:/data" -v "$(pwd)/out:/app/out" voice-audit \
  audit --input /data/calls.jsonl --out /app/out
```

Exit codes: `0` success; `1` the `--fail-on` threshold was breached; `2` unusable
input (missing file, invalid policy file, invalid labels). A malformed **call**
line does not abort the run: it is counted, sampled in the report and skipped.

**Input format** (one JSON object per line):

```json
{"call_id": "c-1", "started_at": "2026-12-03T11:00:00+05:30", "customer_on_dnc": false,
 "turns": [{"index": 0, "speaker": "agent", "text": "Hi, I'm an AI assistant...", "start_ms": 0, "end_ms": 2100}]}
```

---

## Development

```sh
uv sync                    # create .venv exactly from uv.lock
uv run pytest              # tests, with the coverage gate (fails below 95%)
uv run ruff check          # lint
uv run ruff format --check # formatting
uv run mypy src            # strict type checking
```

or `make test` and `make lint`.

**Tests:** 287 tests at 100% line and branch coverage.
- `tests/unit/` has a test file per module, covering edge cases: empty calls, Unicode tricks, checksum boundaries, bad YAML and malformed JSON lines.
- `tests/invariants/` holds the Hypothesis property tests over arbitrary calls:
  - **Totality:** the engine never raises.
  - **Determinism:** the same input always gives the same output.
  - **Well-formedness:** violations reference real turns and known policies.
  - **No PII leakage:** no planted identifier ever appears unmasked in evidence.
  - **Obfuscation invariance:** look-alike, full-width or zero-width variants of a violation are still caught.
- The runner tests prove that 1 worker and N workers give **identical** results in input order, and that input is consumed lazily, with memory bounded.

### Repository layout

```
├── Dockerfile            multi-stage, uv, digest-pinned base images, non-root
├── Makefile              run / build / test / lint
├── pyproject.toml        deps + ruff, mypy (strict), pytest, coverage config
├── uv.lock               fully pinned dependency graph
├── policies/default.yaml the policy pack
├── data/sample/          5,000 generated calls + labels (seed 7)
├── src/voice_audit/      the package (see the table above)
└── tests/                unit/ + invariants/
```

### Dependencies

There are four runtime dependencies, all pinned in `uv.lock`:

| Package | Used for |
|---------|----------|
| pydantic | Validation; JSON parsing in Rust |
| PyYAML | Loading the policy pack, with `safe_load` only |
| Typer | The CLI |
| Jinja2 | Reserved for the HTML report |

Everything else is the standard library (`re`, `unicodedata`,
`concurrent.futures`, `statistics`).

Rejected:
- **scikit-learn:** with numpy and scipy, its install took 104 s of a measured 287 s cold build, which broke the 3-minute limit. Without it, that step takes 14 s.
- **pandas:** counting doesn't need it.
- **orjson:** Pydantic already parses JSON natively.
- **An LLM SDK:** the run must be offline and deterministic.

See `SUBMISSION.md` for the design rationale, benchmarks and limits.
