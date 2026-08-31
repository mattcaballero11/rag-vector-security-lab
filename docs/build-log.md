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
