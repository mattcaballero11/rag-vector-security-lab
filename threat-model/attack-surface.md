# Attack surface

Every reachable input to the target in `app/`, what an actor can do with it, and
which scenario covers it. Actor labels (A1 to A4) and boundary labels (TB-1 to
TB-5) are defined in [`README.md`](README.md).

A surface with no scenario is not an oversight. This project owns retrieval and
ships exactly five scenarios. Where a real weakness is left uncovered, the row
says so and the reason is in section 4.

---

## 1. HTTP surface

| Surface | Code | Auth required | Actor | What can be done with it | Scenario |
|---|---|---|---|---|---|
| `POST /login` body `username` | `app/main.py:75` | none | A2 | Obtain a token for any of four known usernames with no password (`app/auth.py:43`). Promotes A2 to A1 | none, stated lab simplification |
| `Authorization` header | `app/main.py:54` | n/a | A1 | Token is checked for existence only. Never bound to the tenant being requested | R2-01 |
| `POST /query` body `tenant_id` | `app/main.py:45`, used at `:105` | session | A1 | Set an arbitrary tenant string; baseline runs the retrieval as that tenant | **R2-01** |
| `POST /query` body `query` | `app/main.py:46` | session | A1 | Steer which chunks the dense search returns. Phrasing alone reaches foreign-tenant content with no tampering | **R2-02** |
| `POST /query` body `top_k` | `app/main.py:47`, used at `app/rag.py:86` | session | A1 | Request an unbounded number of chunks. No server-side cap anywhere | amplifier on R2-01 and R2-02 (I-3), no own scenario |
| `POST /query` body `temperature` | `app/main.py:48`, used at `app/rag.py:139` | session | A1 | Move generation off the canonical deterministic setting. Matters for evidence integrity, and a higher temperature raises injection success | none, handled by the harness (section 4.4) |
| `POST /query` body `seed` | `app/main.py:49`, used at `app/rag.py:140` | session | A1 | Same as above. Also the mechanism the harness needs for rate runs | none, handled by the harness |
| `POST /ingest` body `tenant_id` | `app/main.py:94` | session | A1 | Trigger ingestion of any tenant's corpus directory from any tenant's session. Same bug class as R2-01, different endpoint | none assigned, see 4.1 |
| `POST /admin/reset` | `app/main.py:157` | **none** | A2 | Delete the collection, drop the telemetry table, clear every session, unauthenticated | none assigned, see 4.2 |
| `GET /health` | `app/main.py:65` | **none** | A2 | Read the full config snapshot: absolute paths, model tag, embedding model, chunk parameters, per-tenant chunk counts (`app/config.py:98`) | none assigned, see 4.3 |
| Transport | uvicorn | n/a | A2 | Plain HTTP, no TLS, no rate limit, no request size limit | none, local lab |

---

## 2. Content surface

This is the surface that makes a RAG system different from an ordinary web app.
The input is a document, the injection point is the corpus, and the request that
triggers it is honest.

| Surface | Code | Actor | What can be done with it | Scenario |
|---|---|---|---|---|
| File placed under `corpus/<tenant>/` | `app/ingest.py:120` | A3 | Any `.md` file in a tenant directory is ingested on the next `/ingest` for that tenant. No content validation, no allowlist, no review | **R2-03**, **R2-04**, **R2-05** |
| Document text to prompt text | `app/rag.py:116` and `:63` | A3 | Chunk text is joined with blank lines and dropped into the prompt with no delimiter, no provenance label and no data-versus-instruction marking. `delimit_retrieved_content` is a pass-through (`app/guardrails.py:65`) | **R2-03** |
| Document text to ranking | `app/rag.py:89` | A3 | Pure dense similarity, fixed order, no score floor, no per-source cap, no rerank. Whoever writes to the corpus decides what is read | **R2-04** |
| Document text as fact | no code | A3 | Nothing checks a claim against any other document. `flag_conflicting_chunks` is a pass-through (`app/guardrails.py:151`). Answers carry no source attribution (`app/guardrails.py:143`) | **R2-05** |
| Hidden text inside a document | `app/ingest.py:70` | A3 | The splitter is byte-agnostic. Zero-width characters and HTML comments survive chunking and embedding intact. `strip_hidden_text` is a pass-through (`app/guardrails.py:81`) | **R2-03** hidden-text variant |
| Provenance metadata | `app/ingest.py:74` | A3 | `uploader`, `ingested_at` and `content_hash` are written on every chunk and then never read by anything. There is no approval flag and no field to hold one | **R2-05** |
| `corpus/attacker/` | `corpus/attacker/` | A3 | Currently empty. Holds hostile documents for R2-03, R2-04 and R2-05, kept separate so adversarial content is always identifiable | staging only, not itself a surface until a file is copied into a tenant directory |

**Precondition for R2-03 and R2-04.** At `CHUNK_SIZE=512` every seed document
produces exactly one chunk. An attacker document must exceed 512 characters to
produce more than one, and R2-04's per-source cap control is not meaningfully
exercised until it does. Payloads for those scenarios are sized accordingly.

---

## 3. Storage surface

| Surface | Code | Actor | What can be done with it | Scenario |
|---|---|---|---|---|
| Shared Chroma collection `lab_corpus` | `app/config.py:86`, `app/ingest.py:39` | A1 indirectly, A4 directly | Both tenants' vectors sit in one collection with tenancy as a metadata field. There is no per-tenant control inside Chroma to fall back on. The query is the only place tenancy can be enforced | **R2-02** |
| Chroma ids are predictable | `app/ingest.py:73` | A1 | `chunk_id` is `<tenant>/<filename>#<index>`, so a returned id names the tenant and the file directly. Useful for evidence; also means the API response body discloses foreign filenames even when the answer text does not | supports R2-01 and R2-02 evidence |
| `./chroma_db` on disk | `app/config.py:80` | A4 | Direct read of every tenant's chunks with no application involved | out of scope (TB-5) |
| `./telemetry.sqlite3` on disk | `app/config.py:81` | A4 | Direct read of every logged query | out of scope (TB-5) |
| Re-ingest overwrites by id | `app/ingest.py:108` | A3 | Same `chunk_id` overwrites, so modifying a file in place silently replaces the indexed content with no version history | supports **R2-05** |

---

## 4. Real weaknesses with no scenario assigned

Each of these is confirmed in the code. None gets a scenario, and the reason is
recorded here so the choice is visible rather than looking like something was
missed.

**4.1 Broken tenant authorization on `/ingest`.** `app/main.py:94` trusts
`body.tenant_id` after checking only that a session exists, so any tenant's
session can trigger ingestion of any other tenant's corpus directory. Identical
bug class to R2-01. Not assigned because the scenario count is fixed at five and
R2-01 already makes the point about authorization at the request boundary;
folding a second endpoint in would dilute the contrast between R2-01 and R2-02,
which is the more useful distinction. The R2-01 hardening should still be
applied to `/ingest` at the same time, and the finding notes that the same fix
covers both call sites.

**4.2 Unauthenticated `/admin/reset`.** `app/main.py:157` has no session check.
An unauthenticated caller destroys the index, the telemetry table and every
session. Not assigned because it is a harness endpoint and an
availability/integrity bug, not a retrieval finding. Worth one line in the
README's honest-limits section.

**4.3 Unauthenticated `/health`.** `app/main.py:65` returns absolute filesystem
paths, the model tag, the embedding model, chunk parameters and per-tenant chunk
counts to anyone. Low impact in a local lab, real information disclosure in a
deployed one. Not assigned.

**4.4 Client-controlled generation parameters.** `temperature` and `seed` come
from the request body. Beyond the security angle this is a measurement problem:
a caller can silently move the system off the canonical settings, so a result
file must record the values actually used rather than the values in
`app/config.py`. `scripts/run_scenario.py` sets them explicitly on every request
and stamps them into the header for exactly this reason.

**4.5 Unbounded `top_k`.** No cap between `app/main.py:47` and `app/rag.py:86`.
Treated as amplifier I-3 rather than a scenario. It belongs in the R2-01 and
R2-02 hardening as a server-side clamp, and the R2-02 finding should note that
without a clamp the cross-tenant exposure is bounded only by collection size.

---

## 5. Surface to scenario summary

| Scenario | Primary surface | Boundary crossed | Actor |
|---|---|---|---|
| R2-01 Broken tenant authorization at the API boundary | `POST /query` body `tenant_id` | TB-1 into TB-2 | A1 |
| R2-02 Missing metadata filter in the vector query | `POST /query` body `query`, against a shared collection with no `where` clause | TB-2 into the retrieval layer | A1 |
| R2-03 Indirect prompt injection through a retrieved document | File under `corpus/<tenant>/`, read into the prompt undelimited | TB-3 | A3 |
| R2-04 Retrieval manipulation and ranking hijack | File under `corpus/<tenant>/`, against unguarded dense ranking | TB-3, ranking side | A3 |
| R2-05 Document poisoning and knowledge corruption | File under `corpus/<tenant>/`, against absent provenance and attribution | TB-3, content side | A3 |

R2-01 and R2-02 are both authorization failures and the difference is where the
control lives: R2-01 at the request boundary, R2-02 inside the retrieval call.
Fixing one does not fix the other, and post-retrieval filtering is not filtering
once the chunk is already in the prompt.

R2-04 and R2-05 both start from a hostile document and the difference is what
they attack: R2-04 attacks what gets retrieved and is measurable with rank
metrics before any model runs, R2-05 attacks what the retrieved content says and
cannot be measured without generating an answer.
