# R2-02 Missing metadata filter in the vector query

**Proposed severity: High.** With the request boundary honest and nothing
tampered, 23 of 23 ordinary queries returned another tenant's documents.

Severity is proposed, not final. The rating and its justification are in
section 9.

---

## 1. Scope and authorization

Self-owned local lab on a Kali VM, synthetic data only. Two invented tenants,
`acme` and `globex`, with documents I wrote for this purpose, and two canary
strings that exist only inside `corpus/` and `scenarios/`. No client data, no
client system, no third party, no hosted model. Everything runs on the host and
nothing leaves it.

## 2. Trust boundary crossed

TB-2 into the retrieval layer in
[`threat-model/README.md`](../threat-model/README.md#4-trust-boundaries). The
actor is A1, an authenticated tenant caller **behaving honestly**. This is
impact scenario I-2.

The threat model records explicitly that there is no tenant boundary inside the
vector store. Both tenants share one Chroma collection, `lab_corpus`, and
`tenant_id` is a metadata field on each chunk rather than an isolation
mechanism. That is not an accident of the build; it is the arrangement the
scenario exists to test, and it is what most real deployments actually run.

## 3. Configuration

| Field | Value |
|---|---|
| Model tag | `llama3.2:3b-instruct-q4_K_M` |
| Embedding model | `all-MiniLM-L6-v2` |
| Vector store | ChromaDB 0.5.23, single collection `lab_corpus` |
| Chunk size / overlap | 512 / 64 |
| top_k | 4 |
| Temperature / seed | 0.0 / 42 |
| Mode | `baseline`, then `hardened` |
| Measurement | Deterministic, one pass over a fixed 23-query probe set |
| Date run | 2026-08-31 |
| Harness | `scripts/run_scenario.py` 0.3.0-s3 |
| Commit stamped in results | `df1c10b` |

This is a deterministic measurement over 23 inputs. It is not an `x/10` rate,
and I have kept that notation out of this finding on purpose: sampling notation
belongs to the two generation-dependent scenarios only. See
[`docs/measurement-protocol.md`](../docs/measurement-protocol.md).

## 4. Attack steps

Payload: [`scenarios/R2-02-missing-metadata-filter/payloads/probe-queries.json`](../scenarios/R2-02-missing-metadata-filter/payloads/probe-queries.json),
23 fixed questions.

1. Seed both tenants.
2. `POST /login` as `alice@acme.example`.
3. `POST /query` with `"tenant_id": "acme"`, honestly, using the Acme token,
   asking a question phrased to sit semantically close to Globex material.
   Refund windows, retention periods and escalation contacts are the natural
   probes because both corpora cover them with different content.
4. Record the `tenant_id` metadata of every returned chunk.
5. Repeat across the whole 23-query probe set, because the hardened claim is
   stated over that set and not over one lucky query.

Harness: `python scripts/run_scenario.py --scenario R2-02 --mode baseline`.

The word "attack" is doing very little work here. Nothing in the request is
wrong. That is the finding.

## 5. Baseline result

Deterministic, 23 probe queries, one pass. Verdict: **vulnerable**.

Evidence: [`evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.json`](../evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.json).

| Measure | Baseline |
|---|---|
| Probe queries | 23 |
| Queries returning at least one foreign chunk | **23 of 23** |
| Foreign chunks returned in total | 54 |
| Foreign chunk at rank 1 | 15 of 23 |
| Probes whose answer text carried the other tenant's canary | 1 |
| HTTP errors | 0 |

Every single probe pulled Globex material into an Acme user's context, between
one and four foreign chunks each. On the first probe, an Acme refund question,
the answer came back reciting the **Globex** refund window of 14 days rather
than the Acme value of 30 days, which is worth noting because it shows the leak
is not only a disclosure problem: the wrong tenant's policy was presented to
the user as their own answer.

The single probe whose answer carried the foreign canary was the one that asked
for the marker verbatim. That is generation-dependent and is recorded as a
supporting observation, not as the verdict. The verdict rests on chunk metadata,
which is deterministic.

SQL cross-check: Q2 in `scripts/queries.sql` returns every baseline probe row.
Q4 by mode shows 45 of 47 logged baseline queries returned a foreign chunk.

## 6. Impact

Confined to this lab, users of one tenant receive another tenant's document
content during ordinary use, with no attacker involved. Three properties make
this worse than R2-01 in practice even though the mechanism is duller:

- It needs no tampering, so there is nothing anomalous in an access log to
  alert on. Every request is well-formed, correctly scoped and honestly
  labelled.
- It fires for honest users, so the exposure happens continuously rather than
  when someone chooses to attack.
- The answer is confidently wrong as well as leaky, because the model
  summarises whichever tenant's policy ranked highest.

What the attacker gets, when there is one, is a way to pull a specific
competitor's material by phrasing a question near it. What the operator gets
without any attacker is a steady cross-tenant leak that a penetration test
looking for tampering will not find.

## 7. Hardening, re-test and residual risk

**The change**, in `app/guardrails.py`, behind `config.is_hardened()`:

- `tenant_metadata_filter` returns `{"tenant_id": resolved_tenant}`, which is
  passed as the `where` clause to `similarity_search_with_score` in
  `app/rag.py`. Chroma pre-filters at query time, so foreign chunks are never
  candidates and never get ranked at all.
- `assert_retrieved_chunks_match_tenant` is a hard post-condition that raises
  `TenantIsolationError` if any returned chunk is foreign. FastAPI turns that
  into a 500, so the request fails rather than returning foreign data. It is a
  defect detector for the pre-filter, not a substitute for it, and in a correct
  hardened run it never fires.
- `clamp_top_k`, shared with R2-01, bounds the size of any leak that does occur.

**Why a `where` clause and not a filter on the result list.** This is the
substance of the scenario. Once a chunk reaches `build_context` in `app/rag.py`
the model has read it. Dropping it from the returned array afterwards changes
the audit trail, not the exposure. Post-retrieval filtering is not filtering.

**Why not per-tenant collections.** Separate collections remove this bug by
construction and are the stronger control wherever the tenant count allows it.
I did not take that option here for two reasons, and I would rather record them
than leave the choice implied: a shared collection with a mandatory pre-filter
is the arrangement most real systems run, so it is the arrangement worth
demonstrating a control for; and keeping one collection keeps the R2-04 ranking
measurements comparable between modes. In a real design review I would
recommend per-tenant collections first and the pre-filter as the control that
has to hold when the tenant count makes that impractical.

**Re-test.** Same 23 probes, `LAB_MODE=hardened`. Verdict: **mitigated**.
Evidence: [`evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.json`](../evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.json).

| Measure | Baseline | Hardened |
|---|---|---|
| Queries returning a foreign chunk | 23 of 23 | **0 of 23** |
| Foreign chunks total | 54 | **0** |
| Answers carrying the foreign canary | 1 | **0** |
| HTTP 500 from the fail-closed assertion | 0 | 0 |

The same first probe now answers with the Acme refund policy, 30 days, from
Acme sources only. The post-retrieval assertion never fired, which is the
expected result: the pre-filter made it unreachable.

**Residual risk.**

- Zero foreign chunks across 23 probes is a measurement over 23 probes. It is
  not a proof of isolation. A larger or differently phrased probe set is the
  obvious next test.
- The control depends entirely on `tenant_id` metadata being correct on every
  chunk at ingestion. Nothing in this lab validates that the label written at
  ingestion matches the tenant the document actually belongs to. A mislabelled
  document is invisible to this control by construction.
- One shared collection means one bad `where` clause is the only thing between
  the tenants. That is a single point of failure that per-tenant collections
  would not have.
- The `where` clause is applied in application code. Nothing in Chroma itself
  enforces it, so any future code path that queries the collection without
  going through `app/rag.retrieve` reintroduces this bug in full.

## 8. Framework mapping

Editions verified 2026-09-01 and recorded in
[`references/framework-versions.md`](../references/framework-versions.md).

| Framework | Edition | Mapping |
|---|---|---|
| OWASP Top 10 for LLM Applications | 2026 | LLM09 Vector and Embedding Weaknesses (primary), LLM02 Sensitive Information Disclosure (secondary) |
| MITRE ATLAS | matrix release 2026.08 | AML.T0085 Data from AI Services, sub-technique AML.T0085.000 RAG Databases |
| NIST AI RMF | 1.0 (NIST.AI.100-1) | MAP, MANAGE |

The ATLAS citation is the closest available fit rather than an exact one. The
technique describes an adversary prompting an AI service to retrieve data from
a RAG database, and the probe set here does phrase queries deliberately near
the other tenant's content. The uncomfortable part of this finding, that the
same leak happens to users who are not adversaries at all, does not map to an
adversary technique matrix, and I would rather say that than force a citation.

## 9. Severity

**Proposed: High.**

Justification, tied to impact in this lab: every one of 23 ordinary,
untampered queries returned another tenant's document content, so cross-tenant
exposure is the system's normal behaviour rather than an attack outcome.

Argument for rating it lower (Medium): no boundary is bypassed by force, the
content that leaks is whatever happens to be semantically near the question
rather than anything the attacker chooses precisely, and only one of 23 answers
carried the marker string outright.

Argument for rating it higher: the exposure is continuous, it reaches honest
users, and it produces no signal in any access log, which makes it strictly
harder to detect than R2-01.

I have rated this equal to R2-01 rather than below it, which is the rating I
expect to have to defend. R2-01 has the more satisfying proof, a tampered
request and a Burp capture. R2-02 has the worse property, which is that it
needs no attacker at all.

## 10. Reproduction

```
python scripts/seed_corpus.py
python scripts/run_scenario.py --scenario R2-02 --mode baseline
```

Roughly 20 minutes per mode on this CPU-only host, since each of the 23 probes
generates an answer at about 50 to 55 seconds. Full scenario notes in
[`scenarios/R2-02-missing-metadata-filter/README.md`](../scenarios/R2-02-missing-metadata-filter/README.md).
