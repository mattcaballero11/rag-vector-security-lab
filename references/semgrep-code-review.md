# Semgrep pass over `app/` (Session 6, optional)

Build spec section 7 calls for an optional static-analysis pass over the target
code with a public ruleset: a real finding gets written up, a clean run gets
recorded as a null result with the ruleset named. This is the null result.

## What was run

| Field | Value |
|---|---|
| Tool | Semgrep 1.175.0 (pip, in `.venv-semgrep/`) |
| Date | 2026-09-01 |
| Target | `app/` only (8 Python files: `__init__.py`, `auth.py`, `config.py`, `guardrails.py`, `ingest.py`, `main.py`, `rag.py`, `telemetry.py`) |
| Rulesets | Semgrep Registry `p/python`, `p/security-audit`, `p/secrets` (community rules, no login) |
| Rules run | 236 (198 Python, 38 multi-language) after de-duplication across the three packs |
| Metrics | disabled (`--metrics=off`, `SEMGREP_SEND_METRICS=off`) |

Command:

```
SEMGREP_SEND_METRICS=off .venv-semgrep/bin/semgrep \
  --config p/python --config p/security-audit --config p/secrets \
  --metrics=off --error --json --output evidence/reports/semgrep_2026-09-01.json \
  app/
```

## Result

**0 findings. 0 parse errors. 0 rule errors.** All 8 files parsed at ~100%.

The JSON report is at `evidence/reports/semgrep_2026-09-01.json` (an empty
`results` array with the run metadata).

## Reading the null result honestly

A clean Semgrep run is not a statement that `app/` is secure. It is a statement
that the community rule packs above found none of the patterns they look for.
Three reasons the result is unsurprising rather than reassuring:

- **The interesting weaknesses in this lab are intentional and semantic, not
  pattern-shaped.** R2-01 is "trust a `tenant_id` from the request body instead
  of the session" and R2-02 is "call `similarity_search` with `filter=None`".
  Neither is a taint-to-sink flow or a dangerous API call; both are ordinary,
  well-typed code that does the wrong authorization thing. No generic Python
  ruleset encodes "this is a broken object-level authorization check", because
  what counts as the authority is application-specific. The threat model and the
  five scenarios carry those; a linter cannot.
- **There is no SQL string building, no `subprocess` with shell, no
  deserialization of untrusted input, no `eval`, no hardcoded secret in
  `app/`.** `telemetry.py` uses parameterized SQLite queries throughout, config
  comes from the environment, and there is no template injection surface. Those
  are the classes `p/security-audit` and `p/secrets` are strongest at, and they
  are genuinely absent.
- **The `auth.py` module is deliberately not real authentication** (no password,
  no signature, no expiry), stated in its own docstring and in the threat model.
  A ruleset that flagged it would be right in general and irrelevant here.

## If this is repeated

- `semgrep login` unlocks additional free registry rules (Pro rules stay
  behind a paid tier). A re-run with the expanded set, and against the whole
  repo rather than just `app/`, is a reasonable Session 7 check before publish.
- `p/llm-security` / `p/owasp-llm` style packs, if a stable public version
  exists at re-run time, would be more on-point than the generic Python packs.
  Verify the pack identifier against the live registry before citing it (spec
  rule 5); do not write a pack name here from memory.
