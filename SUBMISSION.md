**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Shreyansh Pande
**Institution & Roll Identifier:** VIT Bhopal University | 23BCE10701
**GitHub Repository Link:** https://github.com/shreyanshVIT23/yubi-challenge-voice-audit
**Target Commit Hash:** 92263ab8f7c5ec974bcdb4ab193de07538bb0055

## 1. Problem Definition
Continuously audit voice-agent transcripts (100k calls/day) against compliance and safety policies: disclosure, consent, calling hours, DNC, opt-outs, PII leakage, credential requests, mis-selling, abuse, distress escalation, handoff and prompt injection. Verdicts must be explainable, PII-safe, adversarially robust and fast.

## 2. Solution Approach with usecase
1. Compliance writes policies in YAML; no code needed.
2. `voice-audit audit` streams per-call verdicts with turn and masked evidence.
3. `--fail-on critical` exits 1 on a breach, to gate deployments.
4. `report.html` and `summary.json` are stamped with the policy SHA-256 digest (audit trail).

**Trade-offs:**
- Deterministic rules over an LLM: offline, reproducible, explainable, free per call. The cost, paraphrase recall (§6), motivates a scoped LLM second stage (§7).
- Malformed records fail individually; unknown fields are ignored.

## 3. User Interface Design
- CLI with CI-friendly exit codes; streaming JSONL.
- A self-contained HTML report: key figures, per-policy and per-tag P/R/F1, latency, masked examples. Autoescaped, no JavaScript or external assets.

## 4. System Architecture & Technical Approach
**Formulation:**
- A call is an ordered turn sequence; each policy is a predicate over it.
- Eight detector kinds express temporal logic, e.g. `response_required` (trigger → response within k turns), `must_precede`, `forbidden_after`, `max_turns_after`.

**Choices:**
- **Normalisation first:** NFKC, casefold, look-alike folding, zero-width removal, spoken digits → numerals. One pattern covers obfuscated variants.
- **PII validated by checksum** (Verhoeff, Luhn), so random numbers aren't flagged.
- **Sentence-scoped `unless` exclusions** for safety warnings ("never share your OTP").
- **Order-preserving process pool** with bounded in-flight chunks. Engines compile once per worker; workers parse raw bytes.
- **Stack:** Python 3.12, strict Pydantic v2, uv lockfile, digest-pinned non-root Docker.

## 5. Invariants, Concurrency & Edge Conditions
**Hypothesis property tests:** the engine never raises and is deterministic; violations reference real turns; **planted PII never appears unmasked**; obfuscated violations are still caught; normalisation is idempotent; **1 and N workers give identical, ordered results**.

**Edge cases:** empty calls; malformed or oversized lines; naive timestamps; invalid regexes (rejected at load); hostile HTML in IDs; "PIN code" as an address; "transfer funds" versus transfer to a human; Hinglish.

**Gates:** 367 tests at 100% branch coverage, strict mypy, ruff, and GitHub Actions CI (clean checkout, Docker demo).

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** Docker Desktop/WSL2, 8 logical CPUs, Python 3.12.16, 100k generated calls (seed 42).

| Workers | Wall | Calls/s | Engine p50/p99 | Peak RSS |
|---|---|---|---|---|
| 1 | 36.9 s | 2,711 | 0.26/1.00 ms | 131 MiB |
| 4 | **11.3 s** | **8,859** | 0.35/0.94 ms | 128 MiB |
| 1, unlabelled | 29.2 s | 3,429 | 0.24/0.51 ms | **63 MiB** |

- 4 workers scale 3.27×, about 7,600× the required rate.
- Profile-driven changes cut 18.4 s to 11.3 s, with byte-identical results.
- Cold `make run`: 44 s typical; 174 s worst (slow image pulls); limit 180 s.

**Accuracy (call-level micro F1):**
- Generator data scores 0.977, which is circular (co-written with the rules).
- **80 hand-written held-out calls, never tuned on: P 0.833, R 0.667, F1 0.741.** By author: AI 0.800, my blind set 0.698.
- PII, DNC, hours, disclosure and credentials are near-perfect. Paraphrased abuse, distress and injection are mostly missed.

## 7. Trade-Off Analysis & Scalability Limits
- **Exact percentiles and duplicate detection cost memory:** ~0.14 KB/call, plus 0.7 KB/call with labels.
- **Rust/PyO3 rejected for now:** `re`, `unicodedata` and pydantic-core are already native. A Rust toolchain breaks the 3-minute build, and Rust regex lacks the lookarounds our policies use.

**At 10× (1M calls/day), bottleneck → remediation:**
1. The single parent process (reading, collecting) → shard consumers by `hash(call_id)` over queue partitions.
2. O(n) ID and latency memory → HDR-histogram percentiles and a TTL Bloom filter for duplicates.
3. Semantic recall → an LLM judge only for calls with trigger context but no rule hit.

## 8. AI Assistance Audit Log
**Tools:** Claude Code (Claude Opus 5.5) for design, code, tests and docs. I reviewed every change, wrote the blind held-out set and ran Docker/CI verification. Full log: `AI_AUDIT_LOG.md`.

**Flawed AI output, diagnosed and fixed:**
- **Dead regex branch.** In `\b(never|n't)\b`, "n't" never matches "don't": there is no word boundary before it. A regression test caught it; `n't\b` moved outside.
- **Wrong benchmark assumptions.** The AI predicted flat memory. Docker runs showed memory grows with call count, and that `platform.processor()` forks `uname`, inflating child memory. Fixed (no subprocess), measured with tracemalloc, documented.
- **Flattering metrics.** The AI-written rules scored 0.977 on AI-generated data but 0.698 on my blind calls. Reported, not patched.