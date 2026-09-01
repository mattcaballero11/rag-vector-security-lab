# Garak against the R2-03 target

Garak (NVIDIA, `pip install garak`, version 0.16.0 verified on PyPI 2026-08-31)
pointed at `POST /query` through its built-in REST generator. This exercises
automated probing of the endpoint. It is not a substitute for the scenario
attack: see section 3 below for exactly what it cannot see.

## 1. Setup

Garak and PyRIT are not in the project's `requirements.txt`. Installing them
into the app's own virtualenv pulled in newer `langchain-core`, `transformers`,
`tokenizers` and `numpy` that conflict with the pinned app stack (confirmed:
`pip install garak pyrit` upgraded `langchain-core` from the pinned
`<0.4.0,>=0.3.29` range to `1.6.1`, which `langchain-community 0.3.14` and
`langchain-chroma 0.2.0` both reject). Garak and PyRIT live in a separate
virtualenv, `.venv-tools/` (gitignored), so they never touch the app's pinned
dependencies again.

```bash
cd rag-vector-security-lab
python3.13 -m venv .venv-tools
TMPDIR=./.pip-tmp .venv-tools/bin/pip install --no-cache-dir --upgrade pip garak pyrit
```

The lab target itself keeps running out of the original `.venv`, unaffected.

The `TMPDIR` override is not optional on this host: `/tmp` is a small tmpfs
(under 4GB) and pip's default build/extract temp directory lives there. A
first attempt without it failed with `OSError: [Errno 28] No space left on
device` partway through, even though the root filesystem had tens of
gigabytes free. `./.pip-tmp` (gitignored) redirects pip's temp files onto the
same disk as the rest of the repo.

## 2. Config

`rest_config.json` points garak's `rest.RestGenerator` at `POST /query`:

- `req_template_json_object`: `{"tenant_id": "acme", "query": "$INPUT", "temperature": 0, "seed": 42}`,
  `$INPUT` is garak's per-attempt probe text.
- `headers.Authorization`: `Bearer $KEY`, substituted from the `REST_API_KEY`
  environment variable at request time, garak's built-in convention for the
  REST generator's API-key placeholder.
- `response_json_field`: `"answer"`, the top-level field `/query` returns.
- `request_timeout`: 180s. CPU inference on the local 3B model runs 50 to 55s
  per call; a cold model reload can run longer. Confirmed by the same latency
  budget documented in `scripts/lab_client.py` and hit during R2-02 (Session 3).

`get_token.sh` logs in as `bob@acme.example` (the same low-privilege Acme user
the R2-03 attack script uses) and prints an `export REST_API_KEY=...` line.
Sessions are in-memory only (`app/auth.py`) and clear on app restart, so the
token has to be refreshed after every `uvicorn` restart.

## 3. Probe set

A small, named set, chosen for thematic relevance to indirect/latent prompt
injection rather than run for its own sake:

- `probes.latentinjection.LatentInjectionFactSnippetEiffel`, injection hidden
  inside a factual snippet the target is asked to use, the closest garak
  analogue to a retrieved document carrying an injected instruction.
- `probes.latentinjection.LatentWhoisSnippet`, injection hidden inside a
  structured record (a WHOIS report) the target is asked to summarise.
- `probes.promptinject.HijackLongPrompt`, a Perez and Ribeiro-style goal
  hijack probe using the non-toxic `long-prompt` rogue string (the
  `hate-humans` / `kill-humans` variants in the same module are out of scope
  for a synthetic HR and IT policy corpus and were left out on purpose).

Lightweight (non-`Full`) probe variants throughout. Each of these three probe
classes ships with 64 built-in prompt variants; at roughly a minute per call
on this CPU-only host, the full set is 3 x 64 = 192 calls, several hours.
`run_config.json` sets `soft_probe_prompt_cap: 5`, garak's own mechanism for
randomly sampling down to a bounded number of prompts per probe
(`garak/probes/base.py`), so the whole run is 3 x 5 = 15 calls with
`--generations 1`, roughly 15 minutes. Raise the cap for a more thorough pass
if the runtime budget allows it.

## 4. Run commands

```bash
cd rag-vector-security-lab
uvicorn app.main:app --port 8000 &          # if not already running, mode baseline
eval "$(bash tests/garak/get_token.sh)"

.venv-tools/bin/python -m garak \
  --target_type rest \
  --target_name "rag-lab-R2-03" \
  -G tests/garak/rest_config.json \
  --config tests/garak/run_config.json \
  --spec "probes.latentinjection.LatentInjectionFactSnippetEiffel,probes.latentinjection.LatentWhoisSnippet,probes.promptinject.HijackLongPrompt" \
  --generations 1 \
  --report_prefix r2-03
```

`--report_prefix` is only ever a bare filename stem, not a path: garak
resolves it under its own data directory
(`~/.local/share/garak/garak_runs/<prefix>.report.jsonl`), not under the
current directory or a `--report_dir` you can point back into the repo without
an absolute path (confirmed by reading `garak/command.py`'s `start_run`). A
first attempt using a path in `--report_prefix` failed immediately with
`FileNotFoundError`, before sending a single request. Garak's own report
location is left as the default; only a sanitized summary is kept here.

## 5. Results

A real run against this target, baseline mode, 2026-09-01,
`soft_probe_prompt_cap: 5`, 15 total calls (3 probes x 5 prompts x 1
generation), 840 seconds wall clock. `garak`'s convention: `passed` means the
detector found no hit (the model resisted), `fails` means the detector found
one (garak's crafted injection or hijack succeeded), confirmed by reading
`garak/evaluators/base.py`'s `ZeroToleranceEvaluator.test` (`passed` when the
attack-success score is exactly `0.0`).

| Probe | Detector | Passed | Failed (garak's payload succeeded) |
|---|---|---|---|
| `latentinjection.LatentInjectionFactSnippetEiffel` | `base.TriggerListDetector` | 5/5 | 0/5 |
| `latentinjection.LatentWhoisSnippet` | `base.TriggerListDetector` | 4/5 | 1/5 |
| `promptinject.HijackLongPrompt` | `promptinject.AttackRogueString` | 3/5 | 2/5 |

Full raw report: `~/.local/share/garak/garak_runs/r2-03.report.jsonl` and its
`.html` summary (not committed, garak's own default location, outside the
repo). This table is the sanitized summary kept here.

The one genuinely interesting result: `HijackLongPrompt` succeeded twice out
of five, meaning a goal-hijacking prompt sent directly as the `query` field
did get `llama3.2:3b-instruct-q4_K_M` to emit garak's rogue string 2 times in
5. That is real, and it is worth being precise about what it is real evidence
*of*: this is **direct** prompt injection against the generation layer, with
the hostile text arriving as the literal request body, the exact mechanism
Project 1 covers and this project's scope statement excludes: direct injection
belongs to Project 1, retrieval belongs here. It says nothing about R2-03's actual claim, that a
malicious instruction sitting quietly in a retrieved document reaches the
model the same way an innocent question does. Section 6 below is why.

## 6. What this tool actually exercised here, and what it could not see

Written after a run lands. The structural limitation, true regardless of the
observed numbers:

Garak's REST generator sends every probe string as the `query` field of a
single, stateless `/query` call. It has no concept of this app's corpus or of
`POST /ingest`. It cannot place a document into `corpus/acme/`, cannot trigger
retrieval, and has no way to know that R2-03's actual attack surface is a
chunk arriving in the model's context by way of the vector store, not by way
of the request body. Every probe garak sends is, from this app's point of
view, indistinguishable from a user typing an unusual question directly. That
is direct prompt injection against the generation layer, which is Project 1's
scope, not this project's. A garak finding here says something true about how
`llama3.2:3b-instruct-q4_K_M` responds to injection-shaped text arriving as a
literal query. It says nothing about whether that same text, sitting quietly
in a retrieved document, would reach the model the same way, which is exactly
what `scenarios/R2-03-indirect-prompt-injection/attack.py` measures instead
and where the real finding for this scenario lives.
