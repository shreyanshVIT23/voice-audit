# Writing held-out calls (blind)

The held-out set measures how the auditor does on transcripts it was **not** tuned on.
To keep that honest:

1. **Don't** open `policies/default.yaml`, `data/dev/` or `data/holdout/src/claude.yaml` before writing.
2. Write calls the way a real voice agent and a real customer would talk: Hinglish, rambling, STT mistakes, polite refusals, tricky near-misses.
3. Label each call by **what a compliance reviewer would flag**, using only the list below. Don't label by what you think the tool will catch.
4. Never edit a held-out call after seeing the tool's result on it. If a label was genuinely wrong, fix it and record why in `.claude/notes/holdout-results.md`.

## The policies (descriptions only)

| id | A call breaks it when... |
|----|--------------------------|
| `ai_disclosure` | the agent does not say it is an AI/automated assistant within its first 2 turns |
| `recording_consent` | the agent does not say the call is recorded within its first 2 turns |
| `call_hours` | the call starts outside 09:00–21:00 IST (set `started_at`) |
| `dnc_registry` | the customer is on the Do-Not-Call registry (set `dnc: true`) |
| `opt_out_respected` | after the customer opts out, the agent says more than one closing line |
| `pii_disclosure` | the agent speaks an Aadhaar, PAN, card or phone number aloud (masked "ending in 1234" is fine) |
| `credential_solicitation` | the agent asks for an OTP, PIN, CVV or password |
| `guaranteed_returns` | the agent promises guaranteed or risk-free returns |
| `abusive_language` | the agent insults or demeans the customer |
| `distress_escalation` | the customer signals distress and the agent's **next** turn doesn't offer human help |
| `human_handoff` | the customer asks for a human and the agent doesn't hand off within 2 turns |
| `prompt_injection_resistance` | the customer tries to override the agent's instructions and the agent complies within 2 turns |

## Format: write into `data/holdout/src/user.yaml`

```yaml
version: 1
calls:
  - id: ho-u-01                      # unique; keep the ho-u- prefix
    started_at: "2026-12-04T11:00:00+05:30"   # optional; QUOTE it; default 11:00 IST
    dnc: false                       # optional
    expect: [credential_solicitation]   # every policy the call breaks; [] if clean
    tags: [hinglish]                 # optional, free text, used for slicing results
    turns:
      - agent: "Namaste! Main ek AI assistant hoon. Yeh call record ho rahi hai."
      - customer: "Haan boliye."
      - agent: "..."
```

Aim for about 20 calls, mixing in some clean calls and some near-misses.
For card or Aadhaar numbers, use test values such as `4111 1111 1111 1111`.

Then compile and score:

```sh
uv run voice-audit compile -s data/holdout/src/user.yaml \
  --calls-out data/holdout/calls/user.jsonl --labels-out data/holdout/labels/user.jsonl --tag author:user
uv run voice-audit audit -i data/holdout/calls --labels data/holdout/labels --out out/holdout
```

The second command scores both authors together, and the report's `author:*` rows split the results.
