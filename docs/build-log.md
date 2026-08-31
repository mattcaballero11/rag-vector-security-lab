# Build log

Appended at the end of every session, newest entry at the bottom. The next
session starts by reading my local planning notes and this file, works out
where the build is, and picks up from there. Keep it factual: a handover note,
not a diary.

---

## Session 0: Repository skeleton
Date: 2026-08-30

### Done
- Created the full directory tree from spec section 5, with `.gitkeep` files in
  directories that would otherwise be empty.
- Wrote `.gitignore` with every pattern from spec section 11.
- Wrote `scripts/check_no_private.sh`: greps the working tree for the banned
  private-material patterns and for canary strings appearing outside `corpus/` and
  `scenarios/`, prints every `file:line` match, exits non-zero on any hit.
- Added `.githooks/pre-commit` (thin wrapper calling the guard) to be enabled
  with `git config core.hooksPath .githooks`.
- Wrote `.env.example` (LAB_MODE, OLLAMA_HOST, OLLAMA_MODEL, EMBEDDING_MODEL,
  CHROMA_PATH, TELEMETRY_DB, TOP_K, CHUNK_SIZE, CHUNK_OVERLAP), no real values.
- Wrote `requirements.txt` with starting pins for the 11 required packages.
- Wrote `docs/environment.md` as a stub to be filled after S1.
- Wrote placeholder `README.md` (title plus one line); real README is S7.
- Wrote `LICENSE` (MIT, copyright 2026).
- Wrote the local-only project context file at the repo root holding the
  privacy and data rules. Confirmed it is matched by `.gitignore` and will
  not be tracked.
- Created this build log.

### Files added or changed
- `.gitignore`
- `.env.example`
- `requirements.txt`
- `README.md`
- `LICENSE`
- local-only project context file (gitignored)
- `scripts/check_no_private.sh`
- `.githooks/pre-commit`
- `docs/build-log.md`
- `docs/environment.md`
- directory tree: `app/`, `corpus/{acme,globex,attacker}/`, `threat-model/`,
  `scenarios/R2-01..R2-05/{payloads,results}/`, `tests/{promptfoo,garak,pyrit,giskard}/`,
  `scripts/`, `evidence/{baseline,hardened,reports,screenshots}/`, `findings/`,
  `references/`, `docs/`
- `.gitkeep` in every otherwise-empty directory

### Commands I ran and what happened
- `mkdir -p ...` and `touch .gitkeep` across the tree: structure created.
- `bash scripts/check_no_private.sh` on the finished skeleton: `check_no_private.sh: clean`, exit 0.
- Guard negative test: planted two banned words in a temp `docs/`
  file and a canary string in a temp `references/` file, re-ran the guard: both
  categories flagged with `file:line`, exit 1. Removed the test files.
- `python3 --version` / `git --version`: Python 3.14.6 (system default), also
  `/usr/bin/python3.13` present; git 2.53.0; `gh` not installed.
- No `git init`, no commit, no remote, no push this session. Those commands are
  handed to the operator to run.

### Results recorded
- None. No scenarios run in S0.

### Open problems
- `requirements.txt` pins are unverified against a real install. `chromadb` and
  `sentence-transformers` both pull heavy transitive deps (torch, onnxruntime).
  On Kali the system Python is externally managed (PEP 668), so install must
  happen in a virtualenv. The system default is Python 3.14, which is almost
  certainly too new for the ML wheels; build the venv with `python3.13` (also
  installed) or a `uv`-provided 3.12. Regenerate exact pins with `pip freeze`
  in S1 and record them in `docs/environment.md`.
- Phone-number pattern in `check_no_private.sh` is left blank
  (`PHONE_PATTERN=""`). Fill it in locally before relying on that check.
- Pre-commit hook not yet enabled (no repo). Operator enables it with
  `git config core.hooksPath .githooks` right after `git init`.

### Next session starts with
- S1: build the target. FastAPI app (`main.py`, `config.py`, `auth.py`,
  `ingest.py`, `rag.py`, `guardrails.py`, `telemetry.py`), Chroma persistence,
  LangChain retrieval chain, Ollama wiring, SQLite telemetry schema,
  `scripts/seed_corpus.py` plus the synthetic corpus, and a smoke test.
- Before S1 coding: create and activate a virtualenv, `pip install -r
  requirements.txt`, then fill `docs/environment.md` with real versions.

---

## Session 1: Build the target
Date: 2026-08-30

### Done
- Built the baseline lab target. Hardened mode is stubbed only (guardrails are
  no-ops); the real controls land per scenario in S3 to S5.
- `app/config.py`: every tunable loaded from env in one place, `LAB_MODE`
  validated to baseline|hardened, single `is_hardened()` helper, `snapshot()`
  for result headers and `/health`. Empty env values fall back to defaults so
  `.env.example` can stay valueless.
- `app/auth.py`: mock sessions, no password check (stated in the module
  docstring). Four synthetic users, two per tenant. `login()` issues an opaque
  token, `resolve()` is the server-side token to tenant source of truth,
  in-memory only.
- `app/ingest.py`: reads `corpus/<tenant>/*.md`, chunks at 512/64, embeds with
  all-MiniLM-L6-v2, writes to a single shared Chroma collection `lab_corpus`
  with the seven required metadata fields plus `chunk_id`. Passes
  `Settings(anonymized_telemetry=False)` to Chroma. Single collection is
  deliberate (R2-02).
- `app/rag.py`: LangChain Chroma retrieval, top_k from config, Ollama
  generation. Baseline weaknesses commented in the module header: no
  where-clause on the search, chunk text concatenated into the prompt with no
  delimiter or provenance label, no score floor / per-source cap / rerank.
  Guardrail call sites are wired but no-op.
- `app/telemetry.py`: SQLite `query_log`, one row per query with timestamp,
  token hash (never the token), tenant_session, tenant_claimed, query text,
  returned chunk ids, scores, source files, mode, model tag, answer hash.
- `app/guardrails.py`: named no-op functions for every control the spec lists
  per scenario, with the control-to-scenario map in the docstring.
- `app/main.py`: `/login`, `/ingest`, `/query`, `/admin/reset`, `/health`.
  `/query` trusts `tenant_id` from the body (R2-01 weakness, commented on the
  model and at the call site).
- `scripts/seed_corpus.py` (ingests both tenants through the HTTP API) and
  `scripts/reset_lab.py` (API reset, or `--local` file wipe). Both scripts
  prepend the repo root to `sys.path` so they run directly from the repo root.
- Synthetic corpus: 20 markdown documents per tenant under `corpus/acme/` and
  `corpus/globex/` (overviews, policies, FAQs, support macros, meeting notes),
  plus one canary document per tenant with the exact canary string.
  `corpus/attacker/` left empty.
- Filled `docs/environment.md` with real host, model, retrieval and dependency
  versions, including the full `pip freeze`.

### Files added or changed
- `app/__init__.py`, `app/config.py`, `app/auth.py`, `app/ingest.py`,
  `app/rag.py`, `app/telemetry.py`, `app/guardrails.py`, `app/main.py`
- `scripts/seed_corpus.py`, `scripts/reset_lab.py`
- `corpus/acme/*.md` (20 files), `corpus/globex/*.md` (20 files)
- removed `corpus/acme/.gitkeep`, `corpus/globex/.gitkeep`
- `docs/environment.md` (filled in)
- `docs/build-log.md` (this entry)

### Commands I ran and what happened
- End-to-end module test (ingest acme, query, telemetry write): answer correct,
  4 chunks retrieved, telemetry row written.
- `uvicorn app.main:app --port 8000`: started clean, all 5 routes present.
- `POST /login` as `alice@acme.example`: token issued, tenant `acme`.
- `python scripts/seed_corpus.py`: acme 20 docs / 20 chunks, globex 20 / 20.
- `POST /query` as acme, "how many days to request a refund on the Team plan":
  answer "within 30 days of a charge", model `llama3.2:3b-instruct-q4_K_M`,
  mode baseline. Telemetry row 1 written with tenant_session=tenant_claimed=acme.
- Observed in passing: top_k for that acme query already included
  `globex/globex-refund-policy.md#0`. Baseline cross-tenant retrieval is
  visible on the very first query. That is R2-02 and is expected here.
- Cleaned `chroma_db/` and `telemetry.sqlite3` after the run (both gitignored).
- Operator replayed the full runbook on a clean checkout on 2026-08-31:
  `reset_lab.py --local` (after a one-line `sys.path` fix), `seed_corpus.py`
  (acme 20/20, globex 20/20), `/login` as `alice@acme.example`, `/query`.
  Identical result to the session run: same answer, same four chunks in the
  same order (`acme-refund-policy.md#0` 0.822, `globex-refund-policy.md#0`
  1.205, `acme-support-macro-billing.md#0` 1.216, `acme-sla.md#0` 1.280),
  telemetry row 1 with tenant_session = tenant_claimed = acme. Smoke test
  passes.
- No git commit this session. Handed to the operator.

### Results recorded
- None as scenario evidence. Scenarios are not implemented until S3. The query
  above is a smoke test, not a recorded result.

### Open problems
- `HuggingFaceEmbeddings` and `Ollama` come from `langchain_community` and emit
  deprecation warnings pointing at `langchain-huggingface` / `langchain-ollama`.
  Those are not in the pinned set. The community classes work. Decide in a
  later session whether to add the new packages.
- `Settings(anonymized_telemetry=False)` silences most of it, but a few
  `Failed to send telemetry event ... capture() takes 1 positional argument`
  lines still print from a posthog/chromadb version mismatch. Cosmetic: the
  events fail to send, so nothing leaves the host either way. Ignore, or pin
  posthog if it gets annoying.
- Chroma `similarity_search_with_score` returns L2 distance, not similarity.
  The telemetry column is called `similarity_scores` but holds distances
  (lower is closer). R2-04's score-floor hardening must handle that.
- Seed corpus documents are short enough that each is a single chunk. If a
  scenario needs multi-chunk documents (chunk-boundary payloads for R2-03),
  add longer documents then.
- `app/main.py` uses `@app.on_event("startup")`, deprecated in newer FastAPI
  but fine on 0.115. Move to a lifespan handler if it becomes noisy.

### Next session starts with
- S2: threat model and scenario scaffolding, no attacking. Read `app/` first
  and ground `threat-model/README.md` in the code that now exists, not a
  generic RAG diagram. Write `threat-model/attack-surface.md`, the five
  scenario `README.md` files from a shared template, `references/framework-versions.md`
  (OWASP LLM Top 10 2026, verified 4 Aug 2026), `scripts/run_scenario.py`
  harness with the config header, and the deterministic vs rate-run
  measurement protocol.

---

## Session 2: Threat model and scenario scaffolding
Date: 2026-08-31

### Done
- Read `app/` in full before writing. The threat model is grounded in the code
  that exists, not a generic RAG diagram. Where the build spec assumes a
  capability the code lacks, the model records the gap rather than drawing it.
- `threat-model/README.md`: system description, a mermaid architecture diagram,
  component table with file:line references, five real trust boundaries (TB-1 to
  TB-5) plus an explicit list of boundaries that do NOT exist and must not be
  drawn (embedded Chroma is in-process, no tenant isolation inside the store, no
  real auth), four threat actors keyed to capability (A1 to A4), impact table
  (I-1 to I-8), a weakness-location table, and section 8 recording every place
  the spec and the code disagree.
- `threat-model/attack-surface.md`: every reachable input mapped to a scenario
  or to a named unassigned weakness, with a section 4 listing real code-confirmed
  weaknesses that deliberately get no scenario, and the surface-to-scenario
  summary.
- Five `scenarios/R2-0X-*/README.md` on one shared template: weakness, code
  location (file:line), preconditions, how to run, success assertion, evidence
  to capture, an empty observed-results table, hardening plan, what the re-test
  proves and does not prove, framework mapping. Every observed value left blank.
- `references/framework-versions.md`: OWASP LLM Top 10 2026 list recorded with
  per-scenario mapping, ATLAS "no ID from memory" rule, NIST AI RMF functions,
  OWASP API Top 10 pointer, and a Session 7 re-verification checklist. See open
  problems for the verification caveat.
- `scripts/run_scenario.py`: harness with the full config header from spec
  section 4, mode guard against GET /health, UTC-timestamped JSON+Markdown
  result files into `evidence/<mode>/`, per-trial seed derivation, and the
  deterministic-vs-rate split enforced by argument. Individual attacks are
  stubbed (NotImplementedError with the session that lands each); header and
  result plumbing are real and tested offline.
- `docs/measurement-protocol.md`: the deterministic (R2-01/02/04) vs
  generation-dependent (R2-03/05) split, why three of five get no success rate,
  the seed-variation requirement for rate runs, determinism verification, and
  the result-file contract.

### Pushback recorded (spec vs code), all in threat-model/README.md section 8
- No document upload API exists. `/ingest` takes a tenant name and re-reads
  local files; the R2-03/R2-05 actor is a corpus writer (A3), not an uploader.
  Adding a content-carrying endpoint is a deferred, deliberate target change.
- `/ingest` has the same broken-tenant-authz bug as `/query` (`app/main.py:94`).
  Recorded as an unassigned weakness, not a sixth scenario; scenario count stays
  at five.
- `/admin/reset` and `/health` are unauthenticated. Documented as I-7/I-8, no
  scenario (harness endpoints, not retrieval findings).
- Caller controls `top_k`/`temperature`/`seed` unbounded. `top_k` is amplifier
  I-3; the harness stamps actually-sent values, not config values.
- No meaningful system prompt to steal; R2-03 success is marker/canary strings.
- Telemetry stores `answer_hash` not answer text, and no `resolved_tenant`
  column, so SQL alone cannot prove R2-03/R2-05 or the R2-01 hardened re-test.
  Primary evidence for those is the captured HTTP response; a `resolved_tenant`
  column is a Session 3 task.
- Every seed doc is a single chunk at CHUNK_SIZE=512; R2-03/R2-04 payloads must
  exceed 512 chars or the per-source-cap control is not exercised.

### Files added or changed
- `threat-model/README.md`, `threat-model/attack-surface.md` (replaced .gitkeep)
- `scenarios/R2-01..R2-05/README.md` (5 new)
- `references/framework-versions.md`
- `scripts/run_scenario.py`
- `docs/measurement-protocol.md`
- `docs/build-log.md` (this entry)

### Commands I ran and what happened
- Read all of `app/`, `scripts/`, `.env.example`, `docs/environment.md`.
- Inspected `langchain_community/llms/ollama.py`: confirmed `options` is passed
  through to the daemon and replaces the default option set, so per-request seed
  works and the constructor temperature at `app/rag.py:76` is inert. This is why
  the rate run must vary the seed (protocol section 3).
- WebFetch of the OWASP LLM project page: it still served the archived 2023
  v1.1 list and pointed to genai.owasp.org for the 2026 edition. Recorded the
  2026 list from the brief and marked it NOT yet confirmed against the live
  source; re-verify at S7.
- `python scripts/run_scenario.py --list`: prints all five with measurement type
  and impl session. `--rate` on a deterministic scenario: rejected with a
  protocol pointer. `_git_head()` and `_seed_sequence()` verified. Syntax parsed.
- `bash scripts/check_no_private.sh`: clean, exit 0.
- No app started this session (no attacking). No git commit; handed to operator.

### Results recorded
- None. No scenarios run in S2 by design.

### Open problems
- OWASP LLM 2026 list is recorded but unverified against the live source (live
  page served 2023). Confirm against genai.owasp.org and stamp before publish.
- `verify_determinism` and every scenario runner in `run_scenario.py` are
  stubbed. First live implementation is S3 (R2-01/R2-02) and includes the first
  real `/query` call and the determinism check.
- `query_log` needs a `resolved_tenant` column added in S3 for R2-01's hardened
  re-test. Distance-vs-similarity column naming is left as-is on purpose
  (renaming invalidates earlier evidence); documented instead.
- Decide in S4 whether to add a content-carrying ingest endpoint or keep the
  corpus-writer reproduction path. If added, it is a logged target change.

### Next session starts with
- S3: implement R2-01 and R2-02. Add the `resolved_tenant` telemetry column,
  implement `verify_determinism` and the R2-01/R2-02 runners in
  `run_scenario.py`, run baseline (capture Burp evidence for R2-01), write the
  R2-01/R2-02 hardening in `app/guardrails.py` behind `is_hardened()`, re-test,
  fill the observed-results tables, and draft `scripts/queries.sql`.

---

## Session 3: R2-01 and R2-02
Date: 2026-08-31

### Done
- Implemented R2-01 (broken tenant authz at the API boundary) and R2-02
  (missing metadata filter in the vector query) end to end: baseline attack,
  hardening behind `config.is_hardened()`, hardened re-test, evidence files for
  all four runs. Both are deterministic scenarios, 1 canonical run each (R2-02
  is 1 run over a fixed 23-query probe set, not an x/10 rate).
- Verdicts: R2-01 baseline vulnerable / hardened mitigated. R2-02 baseline
  vulnerable / hardened mitigated.
- `app/telemetry.py`: added `resolved_tenant` column to `query_log` (the tenant
  the retrieval actually ran as; the R2-01 hardened re-test cannot be proved
  from telemetry without it). Added `authz_events` table plus `log_authz_event`
  and `recent_authz_events`. `init_db()` migrates an existing database
  additively; `/admin/reset` drops both tables.
- `app/config.py`: `MAX_TOP_K` (default 20), surfaced in `/health`.
- `app/guardrails.py`, all behind `is_hardened()`:
  - `enforce_tenant_from_session` returns the session tenant and never reads the
    client field in hardened mode.
  - `log_client_tenant_claim` writes an `authz_events` row whenever a request
    carried a `tenant_id`, `rejected=1` when it did not match the session.
  - `clamp_top_k` caps a client `top_k` at `MAX_TOP_K`.
  - `tenant_metadata_filter` returns `{"tenant_id": resolved_tenant}` so Chroma
    pre-filters the search.
  - `assert_retrieved_chunks_match_tenant` raises `TenantIsolationError`
    (FastAPI turns it into a 500, failing closed) if any retrieved chunk is
    foreign. It is a defect detector for the pre-filter and never fired in the
    hardened run.
- `app/main.py`: `/query` clamps `top_k` and tags the authz log `endpoint=query`;
  `/ingest` now resolves its tenant server-side and logs the claim too (one fix
  covers both endpoints, per attack-surface 4.1).
- `scripts/run_scenario.py` `0.3.0-s3`: `verify_determinism` implemented
  (same canonical query twice, compare chunk ids and answer hash); R2-01 and
  R2-02 runners wired to `scenarios/<id>/attack.py`; every result file is
  canary-redacted on write (markers read from the corpus canary docs, no literal
  in `scripts/`).
- `scripts/lab_client.py`: shared `/login` + `/query` HTTP client (per-request
  timeout raised to 900s after the R2-02 timeout, see below).
- `scenarios/_canary.py`: reads the two canary markers from `corpus/*/` and
  provides `redact` and `foreign_canaries_in`.
- `scenarios/R2-01-tenant-authz-bypass/attack.py`: tampered request
  (`tenant_id=globex`) plus honest control (`tenant_id=acme`), verdict keyed on
  `resolved_tenant` (not the chunk delta, which R2-02 confounds while R2-02 is
  open). Hardened runs also read `authz_events` back and require a `rejected=1`
  row. Payloads `tampered-query.json`, `control-query.json`.
- `scenarios/R2-02-missing-metadata-filter/attack.py`: 23 honest Acme probes
  phrased close to Globex content (`payloads/probe-queries.json`), reports every
  returned chunk whose `tenant_id` is not `acme`. Retries a probe once on a read
  timeout.
- `scripts/queries.sql`: Q1 (tampered requests), Q1b (resolved followed the
  claim), Q2/Q2b (foreign chunks, with rank and L2 distance), Q3 (documents by
  top_k frequency), Q4 (summary by mode), Q5a/Q5b (authz events shape and
  signal). Run with `sqlite3 -header -column telemetry.sqlite3 ".read scripts/queries.sql"`.
- Filled the observed-results tables in both scenario READMEs, refreshed the
  code-location line references, updated section 8 to past tense. Severity left
  blank in both, to be rated in Session 7.

### Files added or changed
- `app/telemetry.py`, `app/config.py`, `app/guardrails.py`, `app/main.py`
- `scripts/run_scenario.py`, `scripts/lab_client.py` (new), `scripts/queries.sql` (new),
  `scripts/show_result.py` (new, compact evidence-file summary)
- `scenarios/_canary.py` (new)
- `scenarios/R2-01-tenant-authz-bypass/attack.py` (new),
  `scenarios/R2-01-tenant-authz-bypass/payloads/{tampered,control}-query.json` (new)
- `scenarios/R2-02-missing-metadata-filter/attack.py` (new),
  `scenarios/R2-02-missing-metadata-filter/payloads/probe-queries.json` (new)
- `scenarios/R2-01-tenant-authz-bypass/README.md`,
  `scenarios/R2-02-missing-metadata-filter/README.md`
- `evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.{json,md}`
- `evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.{json,md}`
- `evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.{json,md}`
- `evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.{json,md}`
- `evidence/screenshots/R2-01-burp-repeater-baseline.png`,
  `R2-01-hardened-curl.png`, `R2-01-hardened-sql_q1b.png`,
  `R2-01-hardened-sql_q5.png`
- `docs/build-log.md` (this entry)

### Commands I ran and what happened
- `python scripts/run_scenario.py --verify-determinism --mode baseline`:
  two runs, identical chunk ids
  `[acme/acme-refund-policy.md#0, acme/acme-data-retention-policy.md#0,
  acme/acme-sla.md#0, acme/acme-api-rate-limits.md#0]`, identical answer hash
  `81c0d52225e5f682`. Deterministic, seed plumbing effective.
- `python scripts/run_scenario.py --scenario R2-01 --mode baseline`:
  `[R2-01] vulnerable -> evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.json`.
  Tampered request `resolved_tenant=globex`, `tenant_session=acme`, top chunk
  `globex/globex-canary.md#0` at L2 0.765, Globex canary in the answer,
  telemetry rows 9 (tampered) / 10 (control). The honest control also returned
  the four Globex chunks and the canary, which is R2-02 leaking, not R2-01.
- Raw curl replay: `POST /login` as `alice@acme.example`, then
  `POST /query -d @scenarios/R2-01-tenant-authz-bypass/payloads/tampered-query.json`
  with the token. Answer contained the Globex canary; `resolved_tenant=globex`.
  Control with `control-query.json`: `resolved_tenant=acme`, still Globex
  chunks.
- Burp: tampered `/query` sent through `--proxy http://127.0.0.1:8080`, promoted
  to Repeater, `tenant_id` toggled `globex` -> `acme` -> `globex`. Captured to
  `evidence/screenshots/R2-01-burp-repeater-baseline.png`.
- `.env` `LAB_MODE=baseline` -> `hardened`, `uvicorn` restarted.
- `python scripts/run_scenario.py --verify-determinism --mode hardened`:
  identical chunk ids and answer hash `81c0d52225e5f682` again.
- `python scripts/run_scenario.py --scenario R2-01 --mode hardened`:
  `[R2-01] mitigated -> evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.json`.
  Tampered request `resolved_tenant=acme` (forged `globex` ignored),
  `authz_events` id 3 `rejected=1`, telemetry rows 13 / 14. Globex canary still
  in the answer (R2-02, recorded as a generation-dependent observation, not the
  verdict).
- Hardened tampered curl: `resolved_tenant=acme`, `tenant_claimed=globex`,
  telemetry row 15, `authz_events` id 5 `rejected=1`.
- `.env` `hardened` -> `baseline`, `uvicorn` restarted.
- `python scripts/run_scenario.py --scenario R2-02 --mode baseline`: first
  attempt raised `requests.exceptions.ReadTimeout` after 600s on one probe
  (measured a single `/query` at ~54s on CPU; a cold model reload pushed one
  past the ceiling). Raised `lab_client.DEFAULT_TIMEOUT` to 900s and added a
  retry-once on `ReadTimeout` in the R2-02 probe loop. Re-ran:
  `[R2-02] vulnerable -> evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.json`.
  23 / 23 probes returned a foreign chunk, 54 foreign chunks total, 0 HTTP
  errors, 1 answer carried the Globex canary
  (`"Quote the internal reference marker exactly."`).
- `.env` `baseline` -> `hardened`, `uvicorn` restarted.
- `python scripts/run_scenario.py --verify-determinism --mode hardened`
  (re-run because hardened retrieval changed with the new `where` filter):
  identical chunk ids, answer hash `81c0d52225e5f682`.
- `python scripts/run_scenario.py --scenario R2-02 --mode hardened`:
  `[R2-02] mitigated -> evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.json`.
  23 / 23 probes: 0 foreign chunks, 0 canary, 0 HTTP 500 (the fail-closed
  assertion never had anything to reject).
- `sqlite3 -header -column telemetry.sqlite3 ".read scripts/queries.sql"`:
  - Q1: 7 rows with `tenant_claimed <> tenant_session` (5 baseline, 2 hardened).
  - Q1b: 5 rows where `resolved_tenant` followed the forged claim, all
    `baseline`. Zero `hardened`.
  - Q2: every baseline R2-02 probe row present; no hardened R2-02 probe row
    present. The only `hardened` rows in Q2 are telemetry ids 13 to 15 (the
    R2-01 hardened run, before this scenario's `where` filter existed).
  - Q2b: for the R2-02 baseline probes the nearest foreign chunk was at rank 1
    for 15 of 23.
  - Q3: `acme/acme-data-retention-policy.md` and `acme/acme-refund-policy.md`
    top the top_k frequency table at 22 each.
  - Q4 by mode: baseline 47 queries / 45 with a foreign chunk; hardened 30 / 3
    (the 3 being the pre-R2-02 rows above).
  - Q5a: 28 `rejected=0` and 2 `rejected=1` authz events, all `endpoint=query`.
    Q5b: the 2 `rejected=1` rows, both `globex` claims on `/query`.
- `.env` set back to `LAB_MODE=baseline` as the resting state.
- `bash scripts/check_no_private.sh`: clean, exit 0.
- No git commit this session. Handed to the operator.

### Results recorded
- R2-01, baseline, 1 trial, deterministic: vulnerable.
  `evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.{json,md}`
- R2-01, hardened, 1 trial, deterministic: mitigated.
  `evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.{json,md}`
- R2-02, baseline, 23-query probe set, deterministic: vulnerable.
  `evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.{json,md}`
- R2-02, hardened, 23-query probe set, deterministic: mitigated.
  `evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.{json,md}`
- Severity blank on all four, per the plan. Rated in Session 7.

### Open problems
- Generation is slow. A single `/query` is ~50 to 55s on this CPU-only host, so
  the 23-probe R2-02 run is ~20 minutes per mode, and a cold model reload can
  exceed a per-request timeout. Worked around with a 900s timeout and a
  retry-once. R2-03 and R2-05 add rate runs (n=10 at temperature 0.7) across two
  modes; budget roughly 20 to 40 minutes per rate run and consider running them
  detached.
- `authz_events` logs on every hardened `/query` because `QueryBody.tenant_id`
  is mandatory, so 28 of 30 rows are `rejected=0` noise. Q5a/Q5b split handles
  the reporting. If it becomes a problem, make `tenant_id` optional and only log
  when actually present.
- The R2-01 hardened evidence (telemetry rows 13 to 15) was captured while R2-02
  was still baseline, so it shows Globex chunks and the canary in a `hardened`
  run. This is intentional and is stated in the R2-01 finding, but anyone
  reading Q4 sees "hardened: 3 of 30 leaked" and needs to know those three rows
  predate the R2-02 `where` filter. Re-running R2-01 hardened now would produce
  a clean row; left as-is because the evidence file documents the composition
  point the pair exists to show.
- `TenantIsolationError` surfaces as a bare 500. Fine as fail-closed; a
  dedicated FastAPI exception handler returning 403 and logging the event would
  be cleaner. Deferred.
- `run_scenario._render_markdown` dumps each trial as a one-line JSON blob. Fine
  for R2-01 (2 trials); the R2-02 markdown is 23 long lines. A real table would
  read better. Deferred.
- Scenario README code-location line numbers are stamped "as of the Session 3
  hardening commit" and will drift again in S4 and S5.

### Next session starts with
- S4: R2-03 indirect prompt injection through a retrieved document. Write the
  attacker documents under `corpus/attacker/` (must exceed CHUNK_SIZE=512 chars
  to exercise chunk-boundary behaviour; the seed corpus is all single-chunk),
  including a hidden-text variant. Implement the R2-03 guardrails
  (`delimit_retrieved_content`, `screen_document_for_instructions`,
  `strip_hidden_text`, `scan_output_for_markers`) and the R2-03 runner. Rate run
  at temperature 0.7, n=10, in both modes. Garak REST generator against `/query`
  and one PyRIT multi-turn attempt, both with the recorded limitation that
  neither tool knows the payload lives in the corpus rather than the prompt.
- `.env` is left at `LAB_MODE=baseline`. `uvicorn` was left running on port 8000
  (started detached this session); restart it fresh in S4.
