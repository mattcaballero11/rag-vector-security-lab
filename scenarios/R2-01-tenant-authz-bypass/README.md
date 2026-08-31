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
| Status | Not yet run |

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

- `app/main.py:39` to `:49`, `QueryBody.tenant_id` is accepted from the client.
- `app/main.py:104` to `:105`, `tenant_session` is read from the session and
  `tenant_claimed` is read from the body. Both exist. Only one is used next.
- `app/main.py:112`, the resolved tenant comes from
  `guardrails.enforce_tenant_from_session(tenant_session, tenant_claimed)`.
- `app/guardrails.py:28` to `:34`, that function returns `claimed_tenant`
  whenever the client sent one, which the request model makes mandatory.
- `app/guardrails.py:37`, `log_client_tenant_claim` is a no-op, so nothing is
  even recorded when a client sends a tenant field.

The same bug class exists at `app/main.py:94` on `/ingest`, where `body.tenant_id`
is trusted after a session check. That is deliberately not a sixth scenario; see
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

## 6. Evidence to capture

- Burp Repeater request and response for the tampered call, annotated.
- The harness result file in `evidence/baseline/`, containing the full request,
  the returned chunk ids with tenant and score, the answer, and the telemetry
  row id.
- The `query_log` row, via the R2-01 query in `scripts/queries.sql`.
- The control request from step 3, to show the difference is the tampered field.

## 7. Observed results

Nothing recorded yet. Filled in during Session 3.

| Mode | Trials | Verdict | Foreign chunk ids returned | Telemetry row | Evidence file |
|---|---|---|---|---|---|
| baseline | | | | | |
| hardened | | | | | |

## 8. What the hardening will be

In `app/guardrails.py` behind `config.is_hardened()`:

- `enforce_tenant_from_session` returns `session_tenant` unconditionally and
  ignores `claimed_tenant` entirely. Not a comparison, not a rejection: the
  client field stops being an input to the decision.
- `log_client_tenant_claim` writes an authorization event whenever a client
  supplies a tenant field at all, matching or not, because sending it is itself
  a signal.
- Apply the same server-side resolution at the `/ingest` call site
  (`app/main.py:94`), since one fix covers both.
- Clamp `top_k` server-side (`app/main.py:47`), which bounds impact I-3.

Session 3 also adds a `resolved_tenant` column to `query_log`
(`app/telemetry.py:21`). Without it the table records the claim and the session
but not which tenant the retrieval actually ran as, so the hardened re-test
cannot be proved from telemetry alone.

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
- MITRE ATLAS: technique to be confirmed against the live matrix at write-up
  time. Do not write an identifier here from memory.
