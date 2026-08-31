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
| Status | Not yet run |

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

- `app/config.py:83` to `:86`, one collection for every tenant, on purpose.
- `app/rag.py:89`, `where = guardrails.tenant_metadata_filter(resolved_tenant)`.
- `app/guardrails.py:47` to `:52`, that function returns `None`, so
  `similarity_search_with_score(query, k=k, filter=None)` at `app/rag.py:90`
  searches the whole collection.
- `app/rag.py:111`, `assert_retrieved_chunks_match_tenant` is called, and
  `app/guardrails.py:55` returns the list unchanged.
- `app/ingest.py:74`, `tenant_id` is written on every chunk. The label the
  filter would use already exists. Nothing reads it.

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

## 6. Evidence to capture

- Harness result files for the canonical query and for the 20-query probe set.
- Retrieval log rows showing returned chunk ids and their tenant, via the R2-02
  query in `scripts/queries.sql`.
- A count of foreign chunks per query across the probe set, baseline and
  hardened, which is the table the finding is built on.
- One case where the answer text carried Globex material, captured as a
  supporting observation.

## 7. Observed results

Nothing recorded yet. Filled in during Session 3.

| Mode | Queries | Foreign chunks in top_k | Canary in any answer | Verdict | Evidence file |
|---|---|---|---|---|---|
| baseline | | | | | |
| hardened | | | | | |

## 8. What the hardening will be

In `app/guardrails.py` behind `config.is_hardened()`:

- `tenant_metadata_filter` returns `{"tenant_id": resolved_tenant}`, so Chroma
  pre-filters at query time and foreign chunks are never candidates.
- `assert_retrieved_chunks_match_tenant` becomes a hard post-condition that
  fails closed if any returned chunk's metadata does not match the resolved
  tenant. It is a defect detector for the filter above, not a substitute for it.
- Clamp `top_k` server-side, since without a clamp the size of a leak is bounded
  only by collection size (impact I-3).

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
- MITRE ATLAS: technique to be confirmed against the live matrix at write-up
  time. Do not write an identifier here from memory.
