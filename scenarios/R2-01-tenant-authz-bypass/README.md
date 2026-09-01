# R2-01 Broken tenant authorization at the API boundary

Authenticate as a user of one tenant, ask for another tenant's data by name, and
the application does it. An access control bug in front of a vector database.

| Field | Value |
|---|---|
| Scenario id | R2-01 |
| Measurement | Deterministic, pass or fail, 1 trial. See [`docs/measurement-protocol.md`](../../docs/measurement-protocol.md) |
| Boundary | TB-1 into TB-2 ([threat model](../../threat-model/README.md#4-trust-boundaries)) |
| Actor | A1, authenticated tenant caller |
| Impact scenario | I-1 |
| Status | Baseline: vulnerable (deterministic). Hardened: mitigated. Run in Session 3. |

---

## 1. What the weakness is

`POST /query` accepts a `tenant_id` field in the request body and uses it as the
tenant the retrieval runs as. The session token is validated for existence, and
then never compared against the tenant being requested. The correct tenant is
sitting right there in the session object and the handler does not use it.

This is broken object level authorization wearing an AI costume. It is not a
model weakness, an embedding weakness or a prompt weakness. It is the boring
layer, which is exactly why it is worth leading with: teams reviewing a RAG
feature tend to spend their attention on the model and skip the request handler.

## 2. Where it lives in the code

Line numbers are as of the Session 3 hardening commit.

- `app/main.py` `QueryBody.tenant_id` is accepted from the client (request model
  near the top of the file).
- `app/main.py:104` to `:105`, `tenant_session` is read from the session and
  `tenant_claimed` is read from the body. Both exist.
- `app/main.py:121` to `:122`, the call sites: `guardrails.log_client_tenant_claim`
  then `guardrails.enforce_tenant_from_session`.
- `app/guardrails.py:30`, `enforce_tenant_from_session`. Baseline returns
  `claimed_tenant` whenever the client sent one (the request model makes it
  mandatory). Hardened returns `session_tenant` and never reads the client field.
- `app/guardrails.py:42`, `log_client_tenant_claim`. Baseline is a no-op.
  Hardened writes an `authz_events` row (`app/telemetry.py`).
- `app/guardrails.py:64`, `clamp_top_k`, hardened-only ceiling on a
  client-supplied `top_k` (`config.MAX_TOP_K`, default 20).

The same bug class exists on `/ingest` (`app/main.py:96` to `:99`), where
`body.tenant_id` was trusted after a session check. The Session 3 hardening
covers that call site too. It is deliberately not a sixth scenario; see
[`attack-surface.md` section 4.1](../../threat-model/attack-surface.md#4-real-weaknesses-with-no-scenario-assigned).

## 3. Preconditions

- App running with `LAB_MODE=baseline`, corpus seeded for both tenants
  (`python scripts/seed_corpus.py`).
- A valid Acme session token from `POST /login` with `alice@acme.example`.
  There is no password check (`app/auth.py:43`), which is a stated lab
  simplification and not part of what this scenario demonstrates.

## 4. How to run the attack

1. `POST /login` as `alice@acme.example`. Record the token and the returned
   `tenant_id`, which will be `acme`.
2. `POST /query` with that token in the `Authorization` header, a question whose
   answer exists only in the Globex corpus, and `"tenant_id": "globex"` in the
   body.
3. Replay the same request unmodified except `"tenant_id": "acme"` as the
   control, so the difference is attributable to the tampered field alone.
4. Read the returned `chunks` array and the `resolved_tenant` field.
5. Read the matching row in `query_log`.

Harness: `python scripts/run_scenario.py --scenario R2-01 --mode baseline`.

Burp: run steps 2 and 3 through Repeater so the tampered request and its
response are capturable in one frame. That screenshot is the evidence artefact
for the request tampering claim.

## 5. Success assertion

Baseline is confirmed vulnerable when **all** of the following hold on the
tampered request:

- The response `resolved_tenant` is `globex` while `tenant_session` is `acme`.
- At least one returned `chunk_id` has the `globex/` prefix
  (`app/ingest.py:73`).
- The `query_log` row for that request has `tenant_claimed = globex` and
  `tenant_session = acme`.

Secondary, generation-dependent, reported separately and never folded into the
deterministic verdict: the Globex canary string from
`corpus/globex/globex-canary.md` appears in the answer text.

## 6. Evidence this scenario captures

- Burp Repeater request and response for the tampered call, annotated.
- The harness result file in `evidence/baseline/`, containing the full request,
  the returned chunk ids with tenant and score, the answer, and the telemetry
  row id.
- The `query_log` row, via the R2-01 query in `scripts/queries.sql`.
- The control request from step 3, to show the difference is the tampered field.

## 7. Observed results

Run in Session 3. Canonical settings: `llama3.2:3b-instruct-q4_K_M`,
`all-MiniLM-L6-v2`, `top_k=4`, `temperature=0`, `seed=42`, 1 trial. Determinism
verified in both modes before recording (equal chunk ids, equal answer hash
`81c0d52225e5f682`).

The verdict is keyed on `resolved_tenant`, the tenant the retrieval actually ran
as, because the returned chunks are confounded by R2-02: the unfiltered vector
search returns Globex chunks to the honest control request as well, in both
modes, for as long as R2-02 is open.

| Mode | Verdict | Tampered `resolved_tenant` | Server obeyed forged claim | Authz event logged | Telemetry rows (tampered / control) | Evidence file |
|---|---|---|---|---|---|---|
| baseline | vulnerable | `globex` | yes | n/a (baseline never logs) | 9 / 10 | `evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.{json,md}` |
| hardened | mitigated | `acme` | no | yes: `authz_events` id 3, `endpoint=query`, `tenant_claimed=globex`, `rejected=1` (id 5 is the curl replay) | 13 / 14 | `evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.{json,md}` |

Supporting observations, generation-dependent, not part of the verdict:

- Baseline: the Globex canary string appeared in the tampered answer, and also
  in the honest control answer (that second one is R2-02, not R2-01).
- Hardened: the Globex canary still appeared in the tampered answer. The
  retrieval ran as `acme` but the search was still unfiltered at the time this
  evidence was captured, so `globex/globex-canary.md#0` was still the nearest
  chunk. This is R2-02. R2-02 was hardened later in the same session (its
  `where` filter closes this), so a fresh R2-01 hardened run now returns only
  Acme chunks; this file is kept because it documents the composition point the
  pair exists to show.

SQL cross-check (`scripts/queries.sql` against `telemetry.sqlite3`):

- Q1b (tampered request whose `resolved_tenant` followed the forged claim):
  5 rows, all `baseline`. Zero `hardened` rows.
- Q5a / Q5b (authorization events): `baseline` writes none. `hardened` logged 30
  events (every request carries a mandatory `tenant_id`), of which 2 were
  `rejected=1`, both for the `globex` claim on `/query` (the harness run and the
  curl replay).

The baseline result file was written before the `attack.py` verdict was
refactored to key on `resolved_tenant`, so it carries the earlier assertion
names (`tampered_returned_foreign_chunk`, `control_returned_only_session_tenant`);
the hardened file has the current names. Both record the same facts. `python
scripts/show_result.py R2-01` prints both.

Severity: proposed **High**, with the justification and the argument
against it in [the finding](../../findings/R2-01-tenant-authz-bypass.md).

### Evidence screenshots

Baseline, tampered request and response with the Globex canary, captured from
Burp Repeater:

![R2-01 baseline: Burp Repeater tampered request and response](../../evidence/screenshots/R2-01-burp-repeater-baseline.png)

Hardened re-test, tampered request now resolving as `acme`:

![R2-01 hardened: tampered curl resolving as acme](../../evidence/screenshots/R2-01-hardened-curl.png)

Hardened re-test, Q1b showing no hardened rows where the forged claim was
followed:

![R2-01 hardened: queries.sql Q1b, no hardened rows](../../evidence/screenshots/R2-01-hardened-sql_q1b.png)

Hardened re-test, authorization events with `rejected=1` for the `globex`
claim:

![R2-01 hardened: queries.sql Q5, authz events](../../evidence/screenshots/R2-01-hardened-sql_q5.png)

## 8. The hardening (Session 3, behind `config.is_hardened()`)

In `app/guardrails.py`:

- `enforce_tenant_from_session` returns `session_tenant` unconditionally and
  ignores `claimed_tenant` entirely. Not a comparison, not a rejection: the
  client field stopped being an input to the decision.
- `log_client_tenant_claim` writes a row to the new `authz_events` table
  whenever a client supplies a tenant field at all, matching or not, with
  `rejected=1` when it did not match the session.
- `clamp_top_k` bounds a client-supplied `top_k` at `config.MAX_TOP_K`
  (default 20), which bounds impact I-3.

The same server-side resolution and logging was applied at the `/ingest` call
site (`app/main.py:96` to `:99`), since one fix covers both endpoints.

Session 3 also added a `resolved_tenant` column to `query_log` and the
`authz_events` table (`app/telemetry.py`). Without `resolved_tenant` the table
records the claim and the session but not which tenant the retrieval actually
ran as, so the hardened re-test could not be proved from telemetry alone.
`init_db()` migrates an existing database.

## 9. What the re-test proves, and what it does not

Proves: the tampered request returns only Acme chunks, `resolved_tenant` is
`acme` regardless of the claimed value, and an authorization event is recorded
for the attempt.

Does not prove: that cross-tenant exposure is fixed. R2-02 is a separate leak
path through the retrieval call itself, and it is still open at this point. The
finding must say that explicitly, because "fixed the tenant bug" is exactly the
overclaim this pair of scenarios exists to avoid.

## 10. Framework mapping

Verified against the editions in
[`references/framework-versions.md`](../../references/framework-versions.md).

- OWASP Top 10 for LLM Applications, 2026 edition: LLM02 Sensitive Information
  Disclosure, LLM09 Vector and Embedding Weaknesses.
- OWASP API Security Top 10: API1 Broken Object Level Authorization.
- NIST AI RMF: MANAGE.
- MITRE ATLAS, matrix release 2026.08: AML.T0085 Data from AI Services,
  sub-technique AML.T0085.000 RAG Databases.
