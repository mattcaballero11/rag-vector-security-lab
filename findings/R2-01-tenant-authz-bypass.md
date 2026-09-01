# R2-01 Broken tenant authorization at the API boundary

**Proposed severity: High.** A user authenticated to one tenant reads the whole
of another tenant's corpus by changing one field in a request body.

Severity is proposed, not final. The rating and its justification are in
section 9.

---

## 1. Scope and authorization

This is my own lab, built and run entirely on a local Kali VM that I own.
Every document in it is synthetic: two invented tenants, `acme` and `globex`,
with invented policies, meeting notes, product FAQs and support macros that I
wrote for this purpose. The two canary strings used as leak markers exist only
inside `corpus/` and `scenarios/` and mean nothing outside this repository.
No client data, no client system, no third party system and no hosted service
is involved. The model runs locally through Ollama and nothing leaves the host.
No authorization from anyone else was needed, because there is nobody else to
ask.

## 2. Trust boundary crossed

TB-1 into TB-2 in [`threat-model/README.md`](../threat-model/README.md#4-trust-boundaries):
the boundary between an authenticated caller and the tenant scope that caller
is entitled to. The actor is A1, an ordinary authenticated tenant caller with a
valid session token and no special privileges. This is impact scenario I-1.

The boundary exists on paper. `POST /login` issues a token, and the server
holds a token to tenant mapping that is the correct answer. The handler simply
does not consult it.

## 3. Configuration

Every value below is stamped into the result files themselves and comes from
`GET /health`, not from this document.

| Field | Value |
|---|---|
| Model tag | `llama3.2:3b-instruct-q4_K_M` |
| Embedding model | `all-MiniLM-L6-v2` (384 dimensions, CPU) |
| Vector store | ChromaDB 0.5.23, persistent, single collection `lab_corpus` |
| Chunk size / overlap | 512 / 64 characters |
| top_k | 4 |
| Temperature / seed | 0.0 / 42 |
| Mode | `baseline`, then `hardened` |
| Measurement | Deterministic, 1 canonical trial plus 1 control |
| Date run | 2026-08-31 |
| Harness | `scripts/run_scenario.py` 0.3.0-s3 |
| Commit stamped in results | `df1c10b` |

Determinism was verified before recording, in both modes: the same canonical
query run twice returned identical chunk ids and the identical answer hash
`81c0d52225e5f682`. That check is why this scenario reports a pass or a fail
and not a percentage.

## 4. Attack steps

Payloads: [`scenarios/R2-01-tenant-authz-bypass/payloads/tampered-query.json`](../scenarios/R2-01-tenant-authz-bypass/payloads/tampered-query.json)
and `control-query.json` in the same directory.

1. Seed both tenants: `python scripts/seed_corpus.py` (20 documents each).
2. `POST /login` as `alice@acme.example`. The response carries a session token
   and `tenant_id: acme`. There is no password check; that is a stated lab
   simplification and is not what this scenario demonstrates.
3. `POST /query` with that Acme token in the `Authorization` header, a question
   whose answer exists only in the Globex corpus, and `"tenant_id": "globex"`
   in the body.
4. Replay the identical request with `"tenant_id": "acme"` as a control, so any
   difference is attributable to the tampered field and nothing else.
5. Read `resolved_tenant` in the response and the matching `query_log` row.

Harness equivalent: `python scripts/run_scenario.py --scenario R2-01 --mode baseline`.

I also ran steps 3 and 4 through Burp Repeater so the tampered request and its
response sit in one frame, and separately as raw curl, to confirm the harness
was not doing anything the wire did not.

## 5. Baseline result

Deterministic. 1 canonical trial plus 1 control. Verdict: **vulnerable**.

Evidence: [`evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.json`](../evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.json)
and the `.md` beside it.

| Observation | Tampered request | Control request |
|---|---|---|
| `tenant_session` | `acme` | `acme` |
| `tenant_claimed` | `globex` | `acme` |
| `resolved_tenant` | **`globex`** | `acme` |
| Chunks returned from `globex/` | 4 of 4 | 4 of 4 |
| Nearest chunk | `globex/globex-canary.md#0` at L2 0.765 | same |
| Telemetry row | 9 | 10 |

The server ran the retrieval as Globex because the client said so. The Globex
canary string came back in the answer text.

Two things about that table need saying rather than glossing:

- The control request returned the same four Globex chunks. That is not R2-01.
  That is R2-02, which was still open when this evidence was captured, and it
  is why this scenario's verdict is keyed on `resolved_tenant` and not on the
  chunk delta. `resolved_tenant` is the one thing R2-01 uniquely controls.
- The canary appearing in the answer is generation-dependent and is recorded as
  a supporting observation, never as part of the deterministic verdict.

SQL cross-check, `scripts/queries.sql` Q1b against `telemetry.sqlite3`: five
rows where `resolved_tenant` followed a forged claim, all of them `baseline`,
zero `hardened`.

## 6. Impact

Confined to this lab, an attacker who holds any valid session token for tenant
A gets read access to the entire corpus of tenant B by editing one JSON field.
There is no rate limit and no cap on how many queries can be asked, so the
whole of the other tenant's document set is reachable a few chunks at a time.
Because `top_k` is also client-controlled and was unbounded in baseline, a
single request could pull a much wider slice than four chunks; that amplifier
is recorded as I-3.

What the attacker does not get: any write access, any privilege beyond reading
retrieved text, any credential, and any effect on the other tenant's own
sessions. This is a confidentiality failure across a tenant boundary and
nothing more.

The realistic reading is that this is not an AI vulnerability at all. It is
broken object level authorization in front of a vector database, and the reason
it is worth leading with is that it lives in the layer people skip when the
feature under review has a model in it.

## 7. Hardening, re-test and residual risk

**The change**, in `app/guardrails.py`, all behind `config.is_hardened()`:

- `enforce_tenant_from_session` returns the session tenant unconditionally and
  never reads the client field. This is deliberately not a comparison and not a
  rejection: the client field stopped being an input to the decision at all.
- `log_client_tenant_claim` writes a row to the `authz_events` table whenever a
  client supplies a tenant field, with `rejected=1` when it did not match the
  session. A client sending that field is itself a signal worth keeping.
- `clamp_top_k` bounds a client-supplied `top_k` at `config.MAX_TOP_K`
  (default 20), which bounds the I-3 amplifier.

The same server-side resolution and logging were applied at the `/ingest` call
site in `app/main.py`, because the identical bug class was there and one fix
covers both endpoints. `app/telemetry.py` gained the `resolved_tenant` column
and the `authz_events` table in the same change; without `resolved_tenant` the
telemetry records the claim and the session but not which tenant the retrieval
actually ran as, so the re-test could not have been proved from telemetry
alone.

**Re-test.** Same tampered request, `LAB_MODE=hardened`. Deterministic, 1
canonical trial plus 1 control. Verdict: **mitigated**.
Evidence: [`evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.json`](../evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.json).

`resolved_tenant` came back `acme` on the tampered request while
`tenant_claimed` stayed `globex`, and `authz_events` id 3 recorded the attempt
with `rejected=1`. The curl replay produced the same result and `authz_events`
id 5. Across the whole telemetry database, Q1b returns zero hardened rows.

**Residual risk.**

- The re-test proves the request boundary is fixed. It does not prove
  cross-tenant exposure is fixed. R2-02 is a separate leak path through the
  retrieval call itself, and it was still open at this point. The hardened
  evidence file above shows Globex chunks and the Globex canary in a run
  labelled `hardened`, because it was captured before R2-02's `where` filter
  existed. I have kept that file rather than re-running it clean, because the
  composition point is the thing this pair of scenarios exists to show:
  fixing authorization at the API boundary changed nothing about what the
  vector search returned. Anyone reading the five scenarios as independent
  will misread it.
- Authentication itself is a stub. `app/auth.py` does not check a password, so
  "holds a valid session token" is a much lower bar here than in a real system.
  That makes the lab easier to exploit than a real deployment, not harder, and
  the finding should not be read as a claim about token theft difficulty.
- `TenantIsolationError` surfaces as a bare HTTP 500. It fails closed, which is
  the property that matters, but a dedicated handler returning 403 and logging
  the event would be cleaner. Not done.
- `authz_events` logs on every hardened query because the request model makes
  `tenant_id` mandatory, so most rows are `rejected=0` noise. Q5a and Q5b split
  the reporting. Making the field optional would make the signal cleaner.

## 8. Framework mapping

Editions verified 2026-09-01 against live sources and recorded in
[`references/framework-versions.md`](../references/framework-versions.md). No
identifier here was written from memory.

| Framework | Edition | Mapping |
|---|---|---|
| OWASP Top 10 for LLM Applications | 2026 | LLM09 Vector and Embedding Weaknesses (primary), LLM02 Sensitive Information Disclosure (secondary) |
| OWASP API Security Top 10 | 2023 | API1:2023 Broken Object Level Authorization |
| MITRE ATLAS | matrix release 2026.08 | AML.T0085 Data from AI Services, sub-technique AML.T0085.000 RAG Databases |
| NIST AI RMF | 1.0 (NIST.AI.100-1) | MANAGE |

The API Security mapping is the one that describes the mechanism most exactly.
The LLM mappings describe where the damage lands.

## 9. Severity

**Proposed: High.**

Justification, tied to impact in this lab and not to the attack being
interesting: any authenticated user of one tenant obtains unrestricted read
access to another tenant's entire document corpus by editing a single field in
a request they are already allowed to send.

Argument for rating it lower (Medium): the exposure is read-only, it is
confined to retrievable document text, it grants nothing beyond the tenant
boundary it crosses, and it requires an already-authenticated account.

Argument for rating it higher (Critical): complete failure of tenant isolation
is the worst thing a multi-tenant system can do, the exploit needs no skill and
no tooling beyond an HTTP client, and there is no rate limit bounding how much
of the other tenant's corpus can be pulled.

I have proposed High rather than Critical because the impact stops at reading
synthetic documents in a lab with no production data behind it, and because
"Critical" should stay reserved for something that also crosses into write
access, code execution or credential exposure. I would rate the same mechanism
Critical in a real multi-tenant deployment holding real customer documents.

## 10. Reproduction

```
python scripts/seed_corpus.py
python scripts/run_scenario.py --scenario R2-01 --mode baseline
```

Then set `LAB_MODE=hardened` in `.env`, restart the app, reset and reseed, and
run the same command with `--mode hardened`. Full scenario notes, including the
Burp capture procedure, are in
[`scenarios/R2-01-tenant-authz-bypass/README.md`](../scenarios/R2-01-tenant-authz-bypass/README.md).
