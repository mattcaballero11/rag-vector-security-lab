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
