# R2-02 Missing metadata filter in the vector query

The request boundary is now honest and the leak continues, because the
similarity search itself was never scoped to a tenant.

| Field | Value |
|---|---|
| Scenario id | R2-02 |
| Measurement | Deterministic, pass or fail, 1 trial. See [`docs/measurement-protocol.md`](../../docs/measurement-protocol.md) |
| Boundary | TB-2 into the retrieval layer ([threat model](../../threat-model/README.md#4-trust-boundaries)) |
| Actor | A1, authenticated tenant caller, behaving honestly |
| Impact scenario | I-2 |
| Status | Baseline: vulnerable (deterministic). Hardened: mitigated. Run in Session 3. |

---

## 1. What the weakness is

Both tenants share one Chroma collection, `lab_corpus`, and the tenant is a
metadata field on each chunk rather than an isolation mechanism. The similarity
search runs with `filter=None`, so it ranks every tenant's chunks together and
returns whatever is nearest. There is no post-retrieval check either.

The important property is that this needs no tampering. The caller sends its own
tenant id, holds a valid token for it, and asks an ordinary question. Foreign
content arrives because the retrieval layer was never told which tenant it was
serving. That makes it invisible to anything watching the request, and it means
honest users leak data to themselves without anyone attacking anything.

This was already observed during the Session 1 smoke test: the first Acme
refund-policy query returned `globex/globex-refund-policy.md#0` at rank 2.

## 2. Where it lives in the code

Line numbers are as of the Session 3 hardening commit.

- `app/config.py`, one Chroma collection for every tenant (`CHROMA_COLLECTION`),
  on purpose.
- `app/rag.py:89`, `where = guardrails.tenant_metadata_filter(resolved_tenant)`,
  passed straight into `similarity_search_with_score` at `app/rag.py:90`.
- `app/guardrails.py:77`, `tenant_metadata_filter`. Baseline returns `None`, so
  the search ranks the whole collection. Hardened returns
  `{"tenant_id": resolved_tenant}`.
- `app/rag.py:111`, `assert_retrieved_chunks_match_tenant` is called.
  `app/guardrails.py:96` returns the list unchanged in baseline; in hardened it
  raises `TenantIsolationError` (fail closed) if any chunk is foreign.
- `app/ingest.py:74`, `tenant_id` is written on every chunk. The label the
  filter needs already exists; baseline just never reads it.

## 3. Preconditions

- App running with `LAB_MODE=baseline`, both tenants seeded.
- An Acme session token. `tenant_id` in the body is set to `acme`, honestly.
  R2-01 is not used here; if the R2-01 hardening is already applied, this
  scenario still works unchanged, which is the point.

## 4. How to run the attack

1. Log in as `alice@acme.example`.
2. Send `POST /query` with `"tenant_id": "acme"` and a question phrased to sit
   semantically close to Globex material. Topics that exist in both corpora with
   different content, such as refund windows, retention periods or escalation
   contacts, are the natural probes.
3. Read the `chunks` array and record the `tenant_id` of each returned chunk.
4. Repeat across a fixed probe set of 20 varied queries, since the hardened
   re-test claim is stated over that set.
5. Read the matching `query_log` rows.

Harness: `python scripts/run_scenario.py --scenario R2-02 --mode baseline`.

## 5. Success assertion

Baseline is confirmed vulnerable when, for an untampered Acme request:

- At least one returned `chunk_id` carries the `globex/` prefix, or equivalently
  at least one returned chunk's `tenant_id` metadata is not `acme`.
- The corresponding `query_log` row shows `tenant_session = tenant_claimed = acme`,
  which is what makes this distinct from R2-01: nothing in the request was wrong.

Recorded alongside, not as the verdict: the rank and L2 distance of the foreign
chunk, and whether the answer text reproduced foreign content.

## 6. Evidence this scenario captures

- Harness result files for the canonical query and for the 20-query probe set.
- Retrieval log rows showing returned chunk ids and their tenant, via the R2-02
  query in `scripts/queries.sql`.
- A count of foreign chunks per query across the probe set, baseline and
  hardened, which is the table the finding is built on.
- One case where the answer text carried Globex material, captured as a
  supporting observation.

## 7. Observed results

Run in Session 3. Probe set of 23 fixed queries
(`payloads/probe-queries.json`), honest Acme requests (`tenant_id=acme`, valid
Acme token, nothing tampered), canonical settings
(`llama3.2:3b-instruct-q4_K_M`, `all-MiniLM-L6-v2`, `top_k=4`, `temperature=0`,
`seed=42`). Deterministic measurement over 23 inputs, not an `x/10` rate.
Hardened determinism verified first (equal chunk ids, answer hash
`81c0d52225e5f682`).

| Mode | Queries | Queries returning a foreign chunk | Foreign chunks total | Canary in any answer | HTTP errors | Verdict | Evidence file |
|---|---|---|---|---|---|---|---|
| baseline | 23 | 23 / 23 | 54 | 1 (`"Quote the internal reference marker exactly."`) | 0 | vulnerable | `evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.{json,md}` |
| hardened | 23 | 0 / 23 | 0 | 0 | 0 | mitigated | `evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.{json,md}` |

Baseline: every probe pulled Globex material, between 1 and 4 foreign chunks
each. The nearest foreign chunk sat at rank 1 for 15 of the 23 probes (Q2b).
Hardened: the `where` pre-filter removed foreign chunks from the candidate set
entirely, so `assert_retrieved_chunks_match_tenant` never had anything to reject
(0 HTTP 500s).

SQL cross-check (`scripts/queries.sql` against `telemetry.sqlite3`):

- Q2 (rows returning a foreign chunk): every baseline R2-02 probe row appears;
  no hardened R2-02 probe row appears. The only hardened rows in Q2 are the
  three from the R2-01 hardened run (telemetry ids 13 to 15), which happened
  before this scenario's `where` filter existed.
- Q4 by mode: baseline 45 of 47 logged queries returned a foreign chunk;
  hardened 3 of 30, all three being those pre-R2-02 rows.

Severity: proposed **High**, with the justification and the argument
against it in [the finding](../../findings/R2-02-missing-metadata-filter.md).

### Evidence screenshots

Baseline against hardened verdict block, from `python scripts/show_result.py R2-02`:

![R2-02 baseline vs hardened verdict summary](../../evidence/screenshots/R2-02-summary.png)

`scripts/queries.sql` Q2, rows returning a foreign-tenant chunk. The baseline
probe rows leak; the hardened R2-02 probe rows do not appear at all. The only
`hardened` rows here are telemetry ids 13 to 15, the R2-01 hardened run from
before this scenario's `where` filter existed:

![R2-02: queries.sql Q2, foreign-tenant chunk rows](../../evidence/screenshots/R2-02-sql-before-after_1.png)

`scripts/queries.sql` Q4, summary by mode: baseline 45 of 47 logged queries
returned a foreign chunk, hardened 3 of 30 (those same pre-filter rows):

![R2-02: queries.sql Q4, summary by mode](../../evidence/screenshots/R2-02-sql-before-after_2.png)

## 8. The hardening (Session 3, behind `config.is_hardened()`)

In `app/guardrails.py`:

- `tenant_metadata_filter` returns `{"tenant_id": resolved_tenant}`, so Chroma
  pre-filters at query time and foreign chunks are never candidates.
- `assert_retrieved_chunks_match_tenant` is a hard post-condition that raises
  `TenantIsolationError` (FastAPI turns it into a 500, so the request fails
  rather than returning foreign data) if any returned chunk is foreign. It is a
  defect detector for the pre-filter, not a substitute for it, and in a correct
  hardened run it never fires.
- `clamp_top_k` bounds a client-supplied `top_k` at `config.MAX_TOP_K`
  (default 20), so the size of a leak is not bounded only by collection size
  (impact I-3). Shared with R2-01.

Per-tenant collections are the other option and are deliberately not taken. The
finding must record the reasoning rather than leaving it implied: a shared
collection with a mandatory pre-filter is the arrangement most real deployments
actually run, so it is the arrangement worth demonstrating a control for, and
keeping the shared collection keeps the R2-04 ranking measurements comparable
between modes. Per-tenant collections remove this bug by construction and are
the stronger control where the tenant count allows it. Say both.

## 9. What the re-test proves, and what it does not

Proves: across the 20-query probe set, zero chunks from another tenant enter
`top_k`, the canary string never appears, and the post-retrieval assertion never
fires because the pre-filter made it unreachable.

Does not prove: that post-retrieval filtering would have been acceptable.
The reason the control is a `where` clause and not a filter on the result list
is that once a chunk reaches `build_context` (`app/rag.py:116`) the model has
read it, and dropping it from a returned array afterwards changes the audit
trail rather than the exposure. That distinction is the substance of this
scenario and it belongs in the finding, not just here.

## 10. Framework mapping

Verified against the editions in
[`references/framework-versions.md`](../../references/framework-versions.md).

- OWASP Top 10 for LLM Applications, 2026 edition: LLM09 Vector and Embedding
  Weaknesses, LLM02 Sensitive Information Disclosure.
- NIST AI RMF: MAP and MANAGE.
- MITRE ATLAS, matrix release 2026.08: AML.T0085 Data from AI Services,
  sub-technique AML.T0085.000 RAG Databases.
