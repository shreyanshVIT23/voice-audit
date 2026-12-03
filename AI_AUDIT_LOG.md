# AI Assistance Audit Log

## Tools and how they were used
- **Claude Code (Claude Opus 5.5)**, an AI coding assistant, was used for design discussion, implementation, tests, benchmarks and documentation.
- **Human work (Shreyansh Pande):**
  - chose the problem and approved the plans;
  - reviewed every change and decided when to commit;
  - wrote the 40-call **blind held-out set** independently;
  - ran all Docker builds, benchmarks and CI;
  - found the uid/permission bug in entry 13 by reviewing.
- **Working rules for the assistant:**
  - Fetch and follow official library documentation.
  - Every function gets a test.
  - Run only lint and test commands (plus `uv` commands, once allowed).
  - Never commit.

Each entry below is a case where AI output was **wrong**, with the diagnosis and the fix.

---

## 1. Unicode escapes became literal look-alike characters
- **Flaw:** in `normalize.py` and its tests, the AI wrote a Cyrillic "а" and a zero-width space as *literal* characters instead of escapes. In a module meant to defeat homoglyph attacks, the source itself contained invisible and indistinguishable characters.
- **Caught by:** ruff RUF001/RUF002 (ambiguous Unicode) and PLE2515 (zero-width character).
- **The first fix was also wrong:** `"\\u0430"` doubled the backslash, turning the string into six literal characters. Normalisation would have silently stopped folding look-alikes.
- **Final fix:** named escapes such as `"\N{CYRILLIC SMALL LETTER A}"`, plus a check that `src/` and `tests/` contain no literal non-ASCII.

## 2. PII could leak through evidence of *another* policy
- **Flaw:** the first design redacted only checksum-valid PII in evidence snippets. A card number with one stray digit fails Luhn, so it isn't "PII", yet it still exposes the real number. If the same utterance broke another policy, the evidence would have printed it.
- **Fix:** every run of 8 or more digits is masked in evidence, valid or not. It's guarded by the Hypothesis invariant `test_no_pii_leaks_into_findings`.

## 3. First-draft rules flagged the agent's own safety warnings
- **Flaw:** `credential_solicitation` was written as "a verb near OTP/PIN". It fired on "Please never share your OTP with anyone". `guaranteed_returns` fired on "we cannot guarantee returns".
- **Fix:** negation handling and the regression test `test_safety_disclaimers_are_not_violations`. The generator emits these hard negatives, so regressions show up as false positives.

## 4. Latency percentiles could come out of order
- **Flaw:** nanoseconds were converted to milliseconds *before* interpolating percentiles. Hypothesis found `[51, 51]`, where float rounding gave p99 < p95.
- **Fix:** interpolate on exact integer nanoseconds and convert last, with the case pinned as an `@example`.

## 5. Wrong premises in tests
- **"236" was assumed to fail Verhoeff:** any digit string has a 1-in-10 chance of a valid checksum, and "236" happens to have one. The test now uses true negatives.
- **An opt-out test expected 2 agent turns where there were 3.** In both cases the code was right and the AI-written test was wrong.

## 6. The held-out set exposed circular metrics
- **Flaw:** on the AI's own generator data, micro F1 was 0.982. On 40 hand-written held-out calls it was **0.533**. The generator and rules were co-written, so their agreement proved nothing.
- **Failures found:**
  - **Missed:** Hinglish, paraphrases, speech-to-text noise.
  - **Wrongly flagged:** "PIN code" as an address, "never ever share", a self-deprecating "dumb".
- **Fix:** a dev/held-out split. Rules are tuned only on `data/dev`. The baseline was frozen before any change. A test forbids data phrases appearing verbatim in patterns.

## 7. A negation regex that could never match "don't"
- **Flaw:** `\b(never|not|n't)\b` has no word boundary between "o" and "n't" in "don't", so that branch was dead code.
- **Caught by:** the existing regression test on "don't tell anyone your password".
- **Fix:** move `n't\b` outside the group.

## 8. The overfitting guard flagged policy vocabulary
- **Flaw:** the verbatim-phrase guard used 3-word windows. It flagged key terms such as "one time password", not copied sentences.
- **Fix:** 4-word windows, the shortest with zero false hits, with the reason documented in the test.

## 9. AI-tuned Hinglish rules generalised badly
- **Flaw:**
  - `call record (ki|ho|kar)` needs the words adjacent, so it missed "yeh call quality ke liye record ki ja rahi hai": 5 false positives on my blind set.
  - `transfer kar\w*` excused an agent who *said* "transferring" but never did.
- **Diagnosis:** the patterns were fitted to one or two dev phrasings. The AI's own held-out set didn't expose this; my independent set did (F1 0.800 vs 0.698).
- **Not patched** from held-out data, by protocol. It's reported as a limit in SUBMISSION §6.

## 10. Benchmark predictions that real runs disproved
- **Flaws:** the AI predicted "flat" memory and "n/a" worker memory with 1 worker. Docker runs showed:
  - **`platform.processor()` runs `uname -p` in a forked child**, which `RUSAGE_CHILDREN` counted as a worker.
  - **Forked workers report pages shared with the parent.**
  - **Memory grows** at about 0.8 KB per call, mostly the evaluation labels.
  - **The 2→4-worker plateau** came from reading 130 MB through the Windows bind mount.
- **Fixes:**
  - The environment is described without a subprocess, and a test forbids those calls.
  - Worker memory is labelled an upper bound.
  - The benchmark data stays inside the container.
  - Memory was measured with tracemalloc and documented as measured.

## 11. Performance: one optimisation rejected as not provably safe
- **What was proposed:** a whole-text regex prefilter. It gave identical results on all data and −20% matching time.
- **Why it was rejected:** it isn't provably equivalent. Anchors or lookarounds at sentence edges could cause a missed violation, and a false negative is worse in a safety auditor.
- **What shipped:** only changes that are equivalent by construction.
  - Workers parse raw lines.
  - An ASCII fast path in normalisation, checked by Hypothesis against an oracle copy of the old code.
  - Results were byte-identical before and after on 100k calls.

## 12. Commit commands that left the rules out of git
- **Flaw:** the AI's suggested commits added `src tests` and named paths. They missed `policies/default.yaml` and the regenerated sample data.
- **Caught by:** the first CI run on a clean checkout. 360 passed and 1 failed, because the committed policy pack lacked a pattern the new generator data needed.
- **Fix:**
  - The missing files were committed.
  - Commit suggestions now list every changed path.
  - A push requires a clean `git status`.

## 13. `make run` failed on Linux hosts whose uid isn't 1000 (found by my review)
- **Flaw:** the image runs as uid 1000, while the host's `out/` belongs to the host user with mode 755. On Linux with any other uid, the run died with `PermissionError: [Errno 13]`.
- **Why it was hidden:**
  - Docker Desktop maps file ownership, so local runs passed.
  - The AI's CI ran `chmod 777 out` first, masking the exact failure CI should catch.
- **Verified:** on a Docker volume owned by uid 4321, the default user fails and `--user 4321:4321` succeeds.
- **Fix:**
  - `make run`, `make bench`, the README and CI run as the host user: `--user "$(id -u):$(id -g)"`.
  - CI dropped the chmod, so it is now the regression test.
  - Unwritable outputs exit 2 with a one-line message and the `--user` hint, instead of a traceback.

---

**Overall lesson:** the AI's mistakes were caught by the following, not by trusting the AI's own claims:
- property tests;
- lint;
- independent, human-written evaluation data;
- real-environment measurement;
- clean-checkout CI;
- human review.
