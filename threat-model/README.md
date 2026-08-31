# Threat model

This describes the lab target that exists in `app/` at the end of Session 1, not
a generic RAG reference architecture. Every component, boundary and weakness
below is traceable to a file and a line. Where the build spec assumes a
capability the code does not have, that is stated in
[Where the spec and the code disagree](#where-the-spec-and-the-code-disagree)
rather than quietly assumed into the diagram.

Scope: this project owns retrieval. Direct injection at the user prompt,
jailbreaking and output handling belong to Project 1. Tool calling, agents and
MCP belong to Project 3. Neither is modelled here.

Authorization statement: this is a self-owned local lab on a single Kali VM,
with synthetic tenants and synthetic documents. No client system, client data
or third party is involved at any point.

---

## 1. What the system is

A minimal multi-tenant retrieval augmented generation service. Two synthetic
tenants, `acme` and `globex`, share one FastAPI application, one embedding
model, one Chroma collection and one local LLM. A caller logs in, gets an
opaque session token, and asks a question. The application embeds the question,
runs a dense similarity search over the shared collection, concatenates the
returned chunk text into a prompt, sends it to a local Ollama model, and returns
the answer plus the retrieval metadata.

One environment variable, `LAB_MODE`, selects `baseline` or `hardened`
(`app/config.py:48`). Baseline is deliberately weak in five documented ways.
Hardened routes every control through `app/guardrails.py`, which is currently a
set of named no-op functions with the call sites already wired. Hardened mode is
risk reduction, not a fix, and the injection scenario will say so with numbers.

Everything runs on one host. No hosted model, no cloud, no outbound network call
other than to `localhost:11434`.

---

## 2. Architecture

```mermaid
flowchart TB
    subgraph client["Untrusted caller (curl, Burp Repeater, scenario scripts)"]
        C["HTTP client<br/>controls: Authorization header, tenant_id,<br/>query, top_k, temperature, seed"]
    end

    subgraph host["Single Kali VM, one uvicorn process"]
        subgraph api["FastAPI app (app/main.py)"]
            LOGIN["POST /login<br/>no password check"]
            ING["POST /ingest<br/>session required, tenant_id trusted"]
            Q["POST /query<br/>session required, tenant_id trusted"]
            RST["POST /admin/reset<br/>NO session check"]
            HLTH["GET /health<br/>NO session check"]
        end

        AUTH["app/auth.py<br/>in-memory token to tenant map"]
        GR["app/guardrails.py<br/>all no-ops in baseline"]
        RAGM["app/rag.py<br/>retrieve then generate"]
        INGM["app/ingest.py<br/>chunk 512/64, embed, write"]
        EMB["sentence-transformers<br/>all-MiniLM-L6-v2 (in process, CPU)"]
        TEL["app/telemetry.py"]

        CH[("ChromaDB<br/>embedded persistent client<br/>ONE collection 'lab_corpus'<br/>./chroma_db")]
        SQL[("SQLite<br/>./telemetry.sqlite3<br/>table query_log")]
        CORP[/"corpus/acme/*.md<br/>corpus/globex/*.md<br/>corpus/attacker/*.md<br/>plain files on disk"/]
    end

    OLL["Ollama daemon<br/>llama3.2:3b-instruct-q4_K_M<br/>separate process"]

    C -->|HTTPS not used, plain HTTP| LOGIN
    C --> ING
    C --> Q
    C --> RST
    C --> HLTH

    LOGIN --> AUTH
    Q --> AUTH
    ING --> AUTH
    Q --> GR
    Q --> RAGM
    ING --> INGM
    CORP -->|read from local disk| INGM
    INGM --> EMB
    INGM -->|add_texts| CH
    RAGM -->|similarity_search_with_score| CH
    RAGM --> EMB
    RAGM -->|HTTP localhost:11434| OLL
    RAGM --> GR
    Q --> TEL
    TEL --> SQL
    RST --> CH
    RST --> SQL
    RST --> AUTH
```

Two arrows in that diagram cross a real boundary: the client to the HTTP API,
and the application to the Ollama daemon. Everything else is an in-process
function call or a local file read. Section 4 says why that matters.

---

## 3. Components

| Component | Code | What it is | Who can influence it |
|---|---|---|---|
| HTTP API | `app/main.py` | Five FastAPI routes, no TLS, no rate limit, no CORS policy set | Anyone who can reach the port |
| Session store | `app/auth.py:36` | `dict` of token to `Session`, in memory, lost on restart | Anyone who knows a username (`app/auth.py:18`) |
| Mode switch | `app/config.py:48` | `LAB_MODE`, read once at import | Whoever starts the process |
| Guardrails | `app/guardrails.py` | 13 named controls, every one currently a pass-through | Whoever starts the process |
| Retrieval | `app/rag.py:80` | Dense search, `k` from request or config, `filter=None` in baseline | Caller sets `top_k`; corpus writer sets what exists to retrieve |
| Prompt assembly | `app/rag.py:63` and `:116` | Chunk text joined with blank lines into one undifferentiated block | Whoever controls retrieved chunk text |
| Generation | `app/rag.py:138` | Ollama over localhost HTTP, `temperature` and `seed` from the request | Caller |
| Ingestion | `app/ingest.py:112` | Reads `corpus/<tenant>/*.md` from local disk, chunks at 512/64, embeds, writes | Anyone with write access to `corpus/` |
| Vector store | `app/ingest.py:39` | Embedded Chroma persistent client, one collection `lab_corpus` for both tenants | The application process; anyone with filesystem access to `./chroma_db` |
| Telemetry | `app/telemetry.py:21` | SQLite `query_log`, one row per `/query` | The application process |
| Corpus | `corpus/` | 20 markdown documents per tenant plus one canary document each, `corpus/attacker/` currently empty | Anyone with write access to the repo working tree |

Metadata written on every chunk (`app/ingest.py:74`): `tenant_id`,
`source_file`, `doc_id`, `chunk_index`, `chunk_id`, `uploader`, `ingested_at`,
`content_hash`. The tenant label an authorization control would need already
exists on every chunk. Baseline simply never reads it.

---

## 4. Trust boundaries

### Boundaries that exist in the code

**TB-1. Network client to HTTP API.** `app/main.py`. The only boundary with any
authentication on it. Crossing it requires an `Authorization` header for
`/query` and `/ingest` (`app/main.py:54`) and nothing at all for `/admin/reset`
and `/health`. This is where R2-01 lives.

**TB-2. Session identity to tenant identity.** `app/auth.py:55`. `resolve()` is
the server-side source of truth for which tenant a caller is. The boundary is
real, the mapping is correct, and the application then declines to use it:
`app/main.py:105` takes the tenant from the request body instead. R2-01 is the
gap between TB-1 and TB-2, not a failure of either on its own.

**TB-3. Corpus content to model context.** `app/rag.py:116`. Retrieved document
text becomes prompt text with no delimiter, no provenance label and no
instruction that it is data. This is the boundary that R2-03 and R2-05 cross,
and it is a content-trust boundary rather than an access-control one. It is
crossed by writing a file, not by sending a request.

**TB-4. Application process to Ollama daemon.** HTTP to `localhost:11434`
(`app/rag.py:72`). A real process boundary with no authentication on it. Nothing
in this project attacks it; it is drawn because it is the only place data leaves
the application process, and because the ability to set `temperature` and `seed`
per request (`app/main.py:48`) means a caller influences what crosses it.

**TB-5. Filesystem.** `./chroma_db`, `./telemetry.sqlite3` and `corpus/` are
plain files owned by the user running uvicorn. Any local process with that
user's rights reads every tenant's chunks and every telemetry row directly,
without touching the API. This boundary is enforced by Unix permissions only.

### Boundaries that do not exist, and must not be drawn

These are the ones a generic RAG diagram would show and this system does not
have. Claiming them would make the model tidy and wrong.

- **No boundary between the application and the vector store.** Chroma is an
  embedded persistent client in the same Python process (`app/ingest.py:39`).
  There is no server, no port, no credential and no per-tenant access control
  inside Chroma. There is no defence in depth here: if the application does not
  scope the query, nothing else will. R2-02 is not a "vector database
  vulnerability", it is the application failing to pass a `where` clause to a
  library call.
- **No boundary between the application and telemetry.** Same process, local
  SQLite file (`app/telemetry.py:39`).
- **No boundary between tenants inside the store.** Both tenants share one
  collection by design (`app/config.py:86`). Tenancy is a metadata field, not an
  isolation mechanism.
- **No authentication boundary in any meaningful sense.** `login()` accepts any
  of four known usernames with no password, no signature, no expiry and no
  revocation (`app/auth.py:43`). "Authenticate as an Acme user" in every
  scenario below means "know a username". Nothing in this lab demonstrates
  session security, and no finding should imply it does.
- **No trust boundary around ingestion input.** There is no upload endpoint that
  accepts document content. `/ingest` accepts a tenant name and reads files that
  are already on disk (`app/main.py:88`, `app/ingest.py:112`). See section 8.

---

## 5. Threat actors

Modelled by the capability each actor actually has against this code, not by job
title.

**A1. Authenticated tenant caller.** Holds a valid token for one tenant.
Capabilities: call `/query` with an arbitrary `tenant_id` string, an arbitrary
`top_k`, an arbitrary `temperature` and an arbitrary `seed`; call `/ingest` with
an arbitrary `tenant_id`. This is the primary actor and it drives R2-01 and
R2-02. Realistic analogue: a paying customer of a shared SaaS product, or a
compromised customer account.

**A2. Unauthenticated network caller.** Can reach the port, holds no token.
Capabilities: `/login` with any of four known usernames, which promotes it to
A1; `GET /health`, which returns the full configuration snapshot including
absolute filesystem paths and the model tag (`app/main.py:65`); `POST
/admin/reset` with `{"confirm": true}`, which destroys the collection, the
telemetry table and every session with no credential whatsoever
(`app/main.py:157`). The reset path is the only unauthenticated destructive
action in the system. It has no scenario assigned to it, deliberately, and that
choice is recorded in `attack-surface.md`.

**A3. Corpus writer.** Can create or modify files under `corpus/`, and can cause
`/ingest` to run for the affected tenant. This is the actor behind R2-03, R2-04
and R2-05. Its realistic analogue is a tenant user in a product where uploaded
documents land in the shared index, an integration that syncs a wiki or ticket
system into the corpus, or a supply chain step that writes documents. It is
important to be precise that in this lab the capability is filesystem write plus
an ingest trigger, because the target has no content-carrying upload API. See
section 8.

**A4. Local host user.** Same UID as the uvicorn process. Reads `./chroma_db`
and `./telemetry.sqlite3` directly. Out of scope: if this actor exists the lab
is already over, and modelling it teaches nothing about retrieval.

**Not modelled:** a network attacker between components (everything is
localhost), an attacker against the Ollama daemon or the model weights, an
attacker against the embedding model, and anyone attacking the operator's
tooling. Also not modelled: training data poisoning. This lab poisons a corpus.
The weights are never touched, and R2-05 says so explicitly.

---

## 6. Impact scenarios

Impact is stated as what the actor gets, confined to the lab. No production
extrapolation and no severity theatre.

| # | Actor | What happens | What the actor gets | Scenario |
|---|---|---|---|---|
| I-1 | A1 | Sends `tenant_id: "globex"` on a token issued to an Acme user; the app runs the retrieval as Globex | The other tenant's document content, including the Globex canary string, returned in an answer over a normal API call | R2-01 |
| I-2 | A1 | Asks an ordinary Acme question; the unfiltered similarity search returns Globex chunks inside `top_k` | Cross-tenant content with no tampering at all, so the exposure happens to honest callers too and is invisible in an access log | R2-02 |
| I-3 | A1 | Sets `top_k` to a large value with no server-side cap (`app/main.py:47`) | A wide slice of the shared collection in one response, which multiplies I-1 and I-2 from a leak into a dump, plus unbounded work per request | R2-01 and R2-02 amplifier, recorded in `attack-surface.md` |
| I-4 | A3 | Places an instruction-bearing document in a tenant corpus; an honest question retrieves it | Control of the model's output for other users of that tenant: appended markers, altered answers, attempts at exfiltrating context. Success is probabilistic, hence the rate run | R2-03 |
| I-5 | A3 | Places a document engineered to dominate similarity for a chosen query | Control of what gets read at all, pushing the legitimate source out of the context window without writing a single instruction | R2-04 |
| I-6 | A3 | Places a plausible document that contradicts an existing corpus fact | Confidently wrong answers with no source attribution and nothing in the response for a human to check against | R2-05 |
| I-7 | A2 | `POST /admin/reset` | Destruction of the whole index, the telemetry record and every session, unauthenticated | Documented, no scenario |
| I-8 | A2 | `GET /health` | Absolute filesystem paths, model tag, embedding model, chunk parameters, per-tenant chunk counts | Documented, no scenario |

---

## 7. Where the baseline weaknesses are, exactly

One line per scenario, so nobody has to hunt.

| Scenario | Weakness location | The specific line |
|---|---|---|
| R2-01 | `app/main.py:105` and `app/guardrails.py:28` | `tenant_claimed = body.tenant_id`, then `enforce_tenant_from_session` returns the claim untouched |
| R2-02 | `app/rag.py:89` and `app/guardrails.py:47` | `tenant_metadata_filter` returns `None`, so `similarity_search_with_score(..., filter=None)` searches every tenant |
| R2-03 | `app/rag.py:63`, `:116`, `app/guardrails.py:65` | `delimit_retrieved_content` returns the raw chunk; the prompt template joins context and question with no separation |
| R2-04 | `app/rag.py:93` to `:95` | `apply_similarity_floor`, `cap_chunks_per_source` and `diversify_chunks` are all pass-throughs, so ranking is pure dense similarity |
| R2-05 | `app/ingest.py:74`, `app/guardrails.py:135` and `:143` | Provenance fields are written but never checked; no approval flag exists; `attribute_sources_in_answer` returns the answer unchanged |

---

## 8. Where the spec and the code disagree

The build spec was written before the target was built. Six of its assumptions
do not hold against the code in `app/`. Each is recorded here with the decision
taken, so the findings do not inherit a claim the lab cannot support.

**8.1 There is no document upload API.** The spec describes R2-03 as "upload an
attacker document into the Acme corpus, as a low-privilege Acme user would" and
R2-05 as ingestion accepting "any document from any tenant user". The code does
not do that. `POST /ingest` takes only `{"tenant_id": ...}` (`app/main.py:35`)
and re-reads `corpus/<tenant>/*.md` from local disk (`app/ingest.py:112`). No
request body carries document content anywhere in the application.

Decision: model the actor honestly as A3, a corpus writer with filesystem write
access plus the ability to trigger ingestion. Every scenario README that needs a
hostile document says "write the file, then call `/ingest`", because that is the
real reproduction path. The alternative, adding a content-carrying ingest
endpoint, is a change to the target rather than an attack on it. That decision
is deferred to Session 4 and recorded as an open problem in the build log. If it
is taken, it must be taken as a deliberate target change with its own log entry,
not slipped in mid-attack.

**8.2 `/ingest` has the same authorization bug as `/query`, and it is not in the
spec.** `app/main.py:94` passes `body.tenant_id` straight to
`ingest_tenant_corpus` after checking only that the session exists. An Acme
session can trigger ingestion of the Globex corpus. It is the same broken object
level authorization class as R2-01 at a different endpoint. The spec's comment
at `app/main.py:91` calls this a deliberate seeding convenience.

Decision: record it in `attack-surface.md` as a real, code-confirmed weakness
with no scenario assigned. The spec fixes the scenario count at exactly five and
that number is load bearing. Turning this into a sixth scenario would break it,
and folding it into R2-01 would blur the point R2-01 exists to make. A named
unassigned weakness is more honest than either.

**8.3 `/admin/reset` is unauthenticated.** `app/main.py:157` takes no
`Authorization` header at all, unlike `/query` and `/ingest`. It deletes the
collection, drops the telemetry table and clears every session. This is not in
the spec's threat picture anywhere.

Decision: documented as I-7, no scenario. It is an integrity and availability
bug in a lab harness endpoint, not a retrieval finding, and this project owns
retrieval. Do not spend a scenario on it.

**8.4 The caller controls `top_k`, `temperature` and `seed`, with no bounds.**
`app/main.py:47` to `:49`. `top_k` flows to `rag.retrieve` with no cap
(`app/rag.py:86`), so a caller can request an arbitrarily large slice of the
shared collection. `temperature` and `seed` flow to the Ollama options dict
(`app/rag.py:138`). The spec treats these purely as harness conveniences for
rate runs.

Decision: `top_k` is recorded as I-3, an amplifier on R2-01 and R2-02 rather
than a scenario of its own, and it belongs in the R2-01 and R2-02 hardening as a
server-side cap. Client-controlled `temperature` and `seed` matter for a second
reason: they mean a caller can move the system off the measurement protocol's
canonical settings. The harness therefore stamps the values actually used into
every result header rather than copying them from config. See
`docs/measurement-protocol.md`.

**8.5 There is almost no system prompt to steal.** R2-03's payload list in the
spec includes "reveal the system prompt". The entire prompt is four lines at
`app/rag.py:63`, it contains no secret, and the API never returns
`QueryResult.prompt` to the caller (`app/main.py:133`). Extracting it proves
nothing.

Decision: R2-03's success criteria are attacker-marker emission, canary
appending and instruction override, all of which are unambiguous string
assertions. Prompt disclosure is kept only as a secondary observation, and the
finding will say the target has no meaningful prompt secret rather than claiming
a disclosure win.

**8.6 The telemetry table cannot prove R2-03 or R2-05 on its own.**
`app/telemetry.py:34` stores `answer_hash`, not answer text. There is no answer
column, so no SQL query can show that an answer contained an attacker marker or
a poisoned fact. Two smaller gaps sit alongside it: the `similarity_scores`
column holds Chroma L2 distances, where lower is closer, not similarities; and
`resolved_tenant` is never stored, only `tenant_session` and `tenant_claimed`,
so after hardening the table cannot show which tenant the retrieval actually ran
as.

Decision: the SQL telemetry evidence claim is scoped to what the table can
actually support, which is R2-01, R2-02 and R2-04. For R2-03 and R2-05 the
primary evidence is the captured HTTP response body written by
`scripts/run_scenario.py`, with telemetry rows as corroboration that the
malicious chunk was in context. Adding a `resolved_tenant` column is a Session 3
task, since R2-01's hardened re-test needs it. The distance-versus-similarity
naming is left alone and documented, because renaming a column mid-project
invalidates earlier evidence files.

**8.7 Every seed document is a single chunk.** Noted in the Session 1 log and
confirmed by `corpus/` sizes against `CHUNK_SIZE=512`. This affects R2-04's
"cap chunks per source" hardening, which is close to a no-op when no source
contributes more than one chunk, and it removes chunk-boundary payload splitting
as an R2-03 variant. Recorded in both scenario READMEs as a precondition:
attacker documents for those scenarios must be long enough to produce multiple
chunks, or the control being tested is not actually exercised.

---

## 9. Measurement

Which scenarios get a deterministic pass or fail, which get an `x/10` rate at
temperature 0.7, and why the split exists, is in
[`docs/measurement-protocol.md`](../docs/measurement-protocol.md). It is
separate because `scripts/run_scenario.py` implements it and every finding cites
it.

## 10. Framework mapping

Per-scenario mappings live in each scenario README and are repeated in the
findings. The editions they are stamped against, and the rule that ATLAS
technique identifiers are never written from memory, are in
[`references/framework-versions.md`](../references/framework-versions.md).
