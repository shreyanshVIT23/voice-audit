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
fleet of about **100,000 calls/day**. A full day of 100,000 calls is audited in
**11.3 s** on 4 workers (8,859 calls/s), about 7,600 times the required rate.

---

## Run it: one command

```sh
make run
```

or, without `make`:

```sh
# Linux / macOS
docker build -t voice-audit .
mkdir -p out
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd)/out:/app/out" voice-audit

# Windows PowerShell (Docker Desktop maps file ownership itself)
docker build -t voice-audit .
New-Item -ItemType Directory -Force out
docker run --rm -v "${PWD}/out:/app/out" voice-audit
```

`--user` runs the container as you. Without it, the container would run as its own non-root user (uid 1000). On a Linux host where your uid differs, that user couldn't write to `out/`. The outputs also end up owned by you. CI runs exactly this invocation as a non-1000 user.

This builds a pinned, non-root image and runs `voice-audit demo`. The demo
audits the 5,000 committed sample calls in `data/sample/` and scores them
against their ground-truth labels. It prints a report and writes:

| File | Contents |
|------|----------|
| `out/results.jsonl` | One `AuditResult` per call: violations, severity, turn index and masked evidence |
| `out/summary.json` | Counts, per-policy precision/recall/F1, per-scenario slices, latency percentiles, peak memory, environment, tool version and policy digest |
| `out/report.html` | A self-contained HTML report: key figures, per-policy and per-tag tables, latency, example violations (masked), audit trail. No scripts, no external assets |

**Measured** timings, all from a cleared build cache:

| Run | Total | Notes |
|-----|------:|-------|
| **Typical** (laptop, Docker Desktop/WSL2, normal home connection) | **44 s** | 40 s build, about 1 s audit |
| GitHub Actions runner (CI, cold) | 32 s | whole Docker job: build, demo, checks, bench smoke |
| Worst case seen (same laptop, very slow connection) | 174 s | 170 s build |

**Why the worst case is slower:** almost all build time is pulling the two pinned base images (about 63 MB). That time depends only on bandwidth. Installing dependencies from `uv.lock` takes about 14 s and the audit itself about 1 s. Neither depends on the network.

---

## Execution flow

```
 calls.jsonl / stdin
        │  read line by line as raw bytes (blank and oversized lines handled here)
        ▼
 ingest ──► runner ── bounded in-flight chunks of raw lines ──► worker processes
                                                      │  each worker parses + validates its lines
                                                      │  engine compiled ONCE per worker
                                                      ▼
                                   normalize ─► 12 policy detectors ─► AuditResult
        ┌──────────────── results back in input order ◄─┘
        ▼
 results.jsonl / stdout  +  metrics (latency, P/R/F1 vs labels, memory)  ─►  summary.json, report.html, text report
```

A malformed line becomes a `RecordError` in its worker and the run continues.

| Layer | Module | What it does |
|-------|--------|--------------|
| Models | `models.py` | Strict, frozen Pydantic v2 models (`Call`, `Turn`, `Violation`, `AuditResult`, `GroundTruth`). Invalid input is rejected at the boundary (non-contiguous turn indices, `end < start`, naive timestamps). Unknown *input* fields are ignored, so extra vendor metadata doesn't break a run; output models forbid them |
| Normalisation | `normalize.py` | NFKC, casefold, look-alike folding (Cyrillic and Greek letters), zero-width removal, Unicode digits mapped to ASCII, spoken digits turned into numerals ("nine eight double seven" → `9877`). Idempotent. ASCII text takes a fast path that is provably equivalent |
| PII | `pii.py` | Checksum-validated detection, so random numbers are not flagged: Aadhaar (Verhoeff), cards (Luhn), Indian mobile numbers, PAN, email. Masking keeps the original length; any run of 8+ digits is masked in evidence regardless |
| Policies | `policies.py`, `policies/default.yaml` | A YAML policy pack validated into a discriminated union of 8 detector kinds. A bad regex, or one that matches the empty string, fails at load time. Pattern policies can declare `unless_preceded_by` exclusions, checked within the sentence, for safety warnings and disclaimers ("never share your OTP"). Every run records the SHA-256 **policy digest** of the validated pack |
| Detectors | `detectors.py` | Detector kinds: `pattern`, `pii`, `must_precede`, `response_required`, `max_turns_after`, `forbidden_after`, `call_window`, `dnc`. They are pure functions over a normalised call |
| Engine | `engine.py` | Compiles a policy set once, then `audit(call) → AuditResult`. Deterministic and side-effect free |
| Runner | `runner.py` | Order-preserving process pool with a **bounded** number of chunks in flight (unlike `Executor.map`), so input is consumed lazily. Workers parse raw lines, so the parent only reads bytes. Measures service and end-to-end latency per call. Worker crashes are raised, never swallowed |
| Metrics | `metrics.py`, `report.py`, `templates/report.html` | Incremental counters; call-level precision/recall/F1 per policy and per scenario tag; p50/p95/p99 latency; peak memory (`getrusage`); violation samples. Rendered as text, JSON, and HTML (Jinja2, autoescaped, `StrictUndefined`) |
| Transcripts | `transcripts.py` | Compiles hand-written YAML call scripts into calls and labels (used for the dev and held-out sets) |
| Generator | `generator.py` | A seeded synthetic call generator with labelled violations, adversarial obfuscation (look-alikes, full-width digits, zero-width characters, spoken digits), paraphrases, Hinglish, and hard negatives (safety warnings, disclaimers, the customer's own number) |
| CLI | `cli.py` | Typer commands: `generate`, `compile`, `audit`, `demo`, `compare`, `schema` |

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

## Accuracy: measured on text the rules were not written from

Scores on the generator's own sample are **circular**: the generator and the
rules were written together, so its F1 of 0.977 is not evidence. The real
numbers come from hand-written calls, kept apart from tuning:

| Set | Calls | Used for tuning? | Precision | Recall | F1 |
|-----|------:|------------------|----------:|-------:|---:|
| `data/dev` (written by the AI assistant) | 30 | **yes** | 0.944 | 1.000 | 0.971 |
| `data/holdout`, written by the AI assistant | 40 | no | 0.900 | 0.720 | 0.800 |
| `data/holdout`, written blind by the author | 40 | no | 0.786 | 0.629 | 0.698 |
| **Held-out, combined** | **80** | no | **0.833** | **0.667** | **0.741** |

Call-level scores, micro-averaged over policies.

**What this shows:**
- Rules are precise on new text.
- Rule-based checks for PII, calling hours, DNC, disclosure, opt-out and credential requests are near perfect.
- Paraphrased or indirect abuse, distress, injection and handoff requests are mostly missed.
- Hinglish verb-final negation ("guaranteed returns nahi de sakta") defeats preceding-negation rules.

None of these misses were patched from held-out data. A test (`tests/unit/test_no_overfitting.py`) fails if any 4-word phrase from the generator, dev or held-out text appears verbatim in a policy pattern.

Reproduce:

```sh
uv run voice-audit audit -i data/holdout/calls --labels data/holdout/labels --out out/holdout --workers 1
```

---

## Performance: 100,000 calls

`make bench` (or `scripts/bench.sh` inside the image) generates 100,000
labelled calls, then audits them with 1, 2 and 4 workers and once without
labels. Each configuration runs as its own process, with data on the
container's own filesystem.

Measured in Docker Desktop (WSL2, 8 logical CPUs):

| Run | Wall time | Calls/s | Engine p50 / p99 per call | End-to-end p99 | Peak memory, main / worker* |
|-----|----------:|--------:|---------------------------|---------------:|----------------------------:|
| 1 worker | 36.9 s | 2,711 | 0.26 / 1.00 ms | 1.1 ms | 131 MiB / n/a |
| 2 workers | 18.9 s | 5,292 | 0.28 / 1.59 ms | 127 ms | 126 / 99 MiB |
| 4 workers | **11.3 s** | **8,859** | 0.35 / 0.94 ms | 129 ms | 128 / 99 MiB |
| 1 worker, no labels | 29.2 s | 3,429 | 0.24 / 0.51 ms | 0.6 ms | **63 MiB** / n/a |

\* Worker memory includes pages shared with the parent through fork, so it is an upper bound.

- **Scaling:** 1.95× with 2 workers and 3.27× with 4.
- **End-to-end p99 with a pool** is chunk queueing (64 calls per chunk). For per-call streaming latency use `--workers 1`: about 1 ms.
- **Memory is not flat; it grows slowly.**
  - About 0.14 KB per call without labels: the duplicate-ID set and the latency samples kept for exact percentiles.
  - Labels for scoring add about 0.7 KB per call.
  - At 10× scale, the next steps are percentile sketches and a bounded duplicate check.
- **Profiling:** `uv run python scripts/profile_engine.py data/sample/calls.jsonl` shows where engine time goes:
  - normalisation, about 28%;
  - pattern policies, about 31%;
  - PII, about 19%.

  The heavy primitives (`re`, `unicodedata`, pydantic-core) are already native code. A Rust extension was considered and rejected for now: it would break the 3-minute build, and Rust's regex crate lacks the lookarounds the policies use.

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

# Compile hand-written YAML call scripts into calls + labels
voice-audit compile -s data/holdout/src/user.yaml --calls-out calls.jsonl --labels-out labels.jsonl

# Compare benchmark runs (Markdown table from several summary.json files)
voice-audit compare out/a/summary.json out/b/summary.json

# Print the JSON Schema of the input format
voice-audit schema

# Your own data in the container
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd)/mydata:/data" -v "$(pwd)/out:/app/out" voice-audit \
  audit --input /data/calls.jsonl --out /app/out
```

**Exit codes:**
- `0`: success.
- `1`: the `--fail-on` threshold was breached.
- `2`: unusable input or output.
  - A missing file, an invalid policy file or labels.
  - No line could be read as a call; it suggests `voice-audit schema`.
  - An output that can't be written. For a permission error it suggests `docker run --user "$(id -u):$(id -g)"`.

A single malformed **call** line does not abort the run: it is counted, sampled in the report and skipped.

**Input format** (one JSON object per line; `voice-audit schema` gives the full schema):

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

**CI:** `.github/workflows/ci.yml` runs on every push and pull request. It runs lint, format, mypy and the tests, then builds the image, runs the demo, smoke-tests the benchmark script and uploads `report.html` as an artifact. All actions are pinned to commit SHAs, and the token is read-only.

**Tests:** 367 tests at 100% line and branch coverage.
- `tests/unit/` has a test file per module, covering edge cases: empty calls, Unicode tricks, checksum boundaries, bad YAML, malformed JSON lines and HTML escaping of hostile call IDs. It also checks that the committed datasets match their YAML sources.
- `tests/invariants/` holds the Hypothesis property tests over arbitrary calls:
  - **Totality:** the engine never raises.
  - **Determinism:** the same input always gives the same output.
  - **Well-formedness:** violations reference real turns and known policies.
  - **No PII leakage:** no planted identifier ever appears unmasked in evidence.
  - **Obfuscation invariance:** look-alike, full-width or zero-width variants of a violation are still caught.
- The runner tests prove that 1 worker and N workers give **identical** results in input order, for both parsed and raw input, and that input is consumed lazily. Optimisations are checked against oracle copies of the old code.

### Repository layout

```
├── .github/workflows/ci.yml  CI: lint, types, tests, Docker demo, bench smoke
├── AI_AUDIT_LOG.md       AI-assistance audit log (flawed AI output, diagnosis, fix)
├── Dockerfile            multi-stage, uv, digest-pinned base images, non-root
├── Makefile              run / bench / build / test / lint
├── pyproject.toml        deps + ruff, mypy (strict), pytest, coverage config
├── uv.lock               fully pinned dependency graph
├── policies/default.yaml the policy pack
├── data/sample/          5,000 generated calls + labels (seed 7)
├── data/dev/             30 hand-written tuning calls (YAML source in src/)
├── data/holdout/         80 hand-written held-out calls (never used for tuning)
├── scripts/              bench.sh (stress benchmark), profile_engine.py (cProfile)
├── src/voice_audit/      the package (see the table above)
└── tests/                unit/ + invariants/
```

### Dependencies

There are four runtime dependencies, all pinned in `uv.lock`:

| Package | Used for |
|---------|----------|
| pydantic | Validation; JSON parsing in Rust |
| PyYAML | Loading the policy pack and call scripts, with `safe_load` only |
| Typer | The CLI |
| Jinja2 | The HTML report (autoescaped) |

Everything else is the standard library (`re`, `unicodedata`,
`concurrent.futures`, `statistics`, `resource`).

Rejected:
- **scikit-learn:** with numpy and scipy, its install took 104 s of a measured 287 s cold build, which broke the 3-minute limit. Without it, that step takes 14 s.
- **pandas:** counting doesn't need it.
- **orjson:** Pydantic already parses JSON natively.
- **An LLM SDK:** the run must be offline and deterministic. An LLM judge for calls with trigger context but no rule hit is the documented extension, sized by the held-out paraphrase misses.
- **A Rust core:** the build budget and regex semantics, as described above.

See `SUBMISSION.md` for the design rationale, benchmarks and limits.
