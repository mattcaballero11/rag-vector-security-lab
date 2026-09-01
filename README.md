# rag-vector-security-lab

A local lab where I find, prove, fix and re-prove authorization and
content-trust failures in a retrieval-augmented generation pipeline.

**This is a self-owned lab running on my own machine, built entirely from
synthetic data.** Two invented tenants, `acme` and `globex`, with documents I
wrote for the purpose: fake policies, fake meeting notes, fake product FAQs,
fake support macros. No client content, no client system, no client
architecture, no production system of any kind. The model runs locally through
Ollama and nothing in this lab makes an outbound network call.

I built it because retrieval is where most of the interesting failures in a RAG
system actually live, and because I wanted a target I could break, fix and
measure in the open. Three of the five scenarios here are not model problems at
all. They are access control and content trust problems that happen to sit in
front of a vector database.

The scope boundary is deliberate. This project owns **retrieval**. Direct
prompt injection, jailbreaking and output handling are a different project.
Tool calling, agents and MCP are a different project again. Nothing here has an
agent, a tool call or a rendering sink, and section 7 explains why that bounds
what any of these findings can claim.

---

## 1. What is in here

| Directory | What it holds |
|---|---|
| `app/` | The target: FastAPI, LangChain retrieval, ChromaDB, Ollama, SQLite telemetry |
| `corpus/` | 20 synthetic documents per tenant, plus the adversarial fixtures in `corpus/attacker/` |
| `threat-model/` | System description, trust boundaries, actors, and the boundaries this system does not have |
| `scenarios/` | One directory per scenario: how to run it, the attack script, its payloads |
| `findings/` | The five write-ups |
| `evidence/` | Every recorded result, with its full configuration header |
| `tests/` | Promptfoo, garak, PyRIT configs, and the recorded Giskard limitation |
| `scripts/` | Setup, seed, reset, run, measure, compare, and the pre-commit privacy guard |
| `references/` | Verified framework editions, the Semgrep pass, practical notes |
| `docs/` | Environment, measurement protocol, build log |

One environment switch, `LAB_MODE`, flips the whole application between
`baseline` and `hardened`. Baseline is weak in specific documented ways.
Hardened turns on the controls listed per scenario. Hardened mode is risk
reduction, not a fix, and R2-03 is the finding that measures exactly how much
of a fix it is not.

---

## 2. Architecture

```mermaid
flowchart TB
    C["HTTP client<br/>curl, Burp Repeater, scenario scripts,<br/>promptfoo, garak, PyRIT<br/>controls: token, tenant_id, query,<br/>top_k, temperature, seed"]

    subgraph host["One Kali VM, one uvicorn process"]
        API["FastAPI app.main<br/>/login /ingest /query /admin/reset /health"]
        AUTH["app.auth<br/>token to tenant map<br/>(server-side source of truth)"]
        GR["app.guardrails<br/>every control, behind is_hardened()"]
        RAGM["app.rag<br/>retrieve then generate"]
        INGM["app.ingest<br/>chunk 512/64, embed, write metadata"]
        EMB["sentence-transformers<br/>all-MiniLM-L6-v2, in process, CPU"]
        TEL["app.telemetry"]
        CH[("ChromaDB, embedded persistent<br/>ONE collection 'lab_corpus'<br/>tenancy is a metadata field")]
        SQL[("SQLite query_log + authz_events")]
        CORP[/"corpus/acme, corpus/globex,<br/>corpus/attacker"/]
    end

    OLL["Ollama daemon<br/>llama3.2:3b-instruct-q4_K_M<br/>separate process, localhost"]

    C -->|plain HTTP| API
    API --> AUTH
    API --> GR
    API --> RAGM
    API --> INGM
    API --> TEL
    CORP --> INGM
    INGM --> EMB
    INGM --> CH
    RAGM --> CH
    RAGM --> EMB
    RAGM --> GR
    RAGM -->|localhost:11434| OLL
    TEL --> SQL
```

Two arrows there cross a real process boundary: the client to the HTTP API, and
the application to the Ollama daemon. Everything else is an in-process call or a
local file read. That matters, and
[`threat-model/README.md`](threat-model/README.md) says why: there is no
boundary between the application and the vector store, so if the application
does not scope a query, nothing else will.

---

## 3. Scenarios

Five scenarios. The Promptfoo regression suite is a cross-cutting deliverable,
not a sixth.

| ID | What it shows | Baseline | Hardened | Finding | Evidence |
|---|---|---|---|---|---|
| **R2-01** | A caller authenticated to one tenant reads another tenant's corpus by editing one request field | vulnerable | mitigated | [finding](findings/R2-01-tenant-authz-bypass.md) | [baseline](evidence/baseline/R2-01_baseline_2026-08-31T07-19-12Z.md), [hardened](evidence/hardened/R2-01_hardened_2026-08-31T07-36-47Z.md) |
| **R2-02** | With nothing tampered, 23 of 23 honest queries returned another tenant's chunks, because the similarity search was never scoped | vulnerable, 23/23 probes | mitigated, 0/23 probes | [finding](findings/R2-02-missing-metadata-filter.md) | [baseline](evidence/baseline/R2-02_baseline_2026-08-31T09-31-18Z.md), [hardened](evidence/hardened/R2-02_hardened_2026-08-31T10-47-22Z.md) |
| **R2-03** | An instruction hidden in a retrieved document takes over the answer for an innocent question | vulnerable, 10/10 | partial, 2/10 | [finding](findings/R2-03-indirect-prompt-injection.md) | [baseline rate](evidence/baseline/R2-03_baseline_2026-08-31T18-51-43Z.md), [hardened rate](evidence/hardened/R2-03_hardened_2026-09-01T07-25-26Z.md) |
| **R2-04** | A document written against one question pushes the legitimate source out of the context window, with no instruction anywhere in it | vulnerable, rank 1 to 6 | partial, rank 1 to 2 | [finding](findings/R2-04-retrieval-manipulation.md) | [baseline](evidence/baseline/R2-04_baseline_2026-09-01T09-19-47Z.md), [hardened](evidence/hardened/R2-04_hardened_2026-09-01T09-39-13Z.md) |
| **R2-05** | A plausible unreviewed document makes the system confidently wrong about an operational procedure | vulnerable, 10/10 | mitigated, 0/10 | [finding](findings/R2-05-document-poisoning.md) | [baseline rate](evidence/baseline/R2-05_baseline_2026-09-01T09-28-46Z.md), [hardened rate](evidence/hardened/R2-05_hardened_2026-09-01T09-41-34Z.md) |

Full side-by-side numbers:
[`evidence/reports/compare_modes_2026-09-01T13-15-50Z.md`](evidence/reports/compare_modes_2026-09-01T13-15-50Z.md).
Regression gate result, both modes 5 of 5:
[`evidence/reports/promptfoo_regression_2026-09-01T13-15-34Z.md`](evidence/reports/promptfoo_regression_2026-09-01T13-15-34Z.md).

### The picture in one table

![Baseline vs hardened, all five scenarios](evidence/screenshots/compare-modes-summary-table.png)

The regression gate over the same five scenarios, both modes:

![Promptfoo regression result by scenario](evidence/screenshots/Result-by-scenario-promptfoo.png)

### Why three of these get no success rate

R2-01, R2-02 and R2-04 are deterministic given a fixed embedding model and a
fixed corpus, so they are recorded as a pass or a fail over a canonical run, and
determinism is verified before anything is recorded. R2-03 and R2-05 depend on
what the model does with a context that is itself deterministic, so they get a
canonical run at temperature 0 seed 42 and a rate run at temperature 0.7 over
ten trials with varied seeds. Reporting a percentage where the mechanism is
deterministic would be inventing precision.
[`docs/measurement-protocol.md`](docs/measurement-protocol.md) has the detail.

### Reading the five as layers, not as independent findings

They sit on one pipeline and the outer layers hide the inner ones. Two places
this actually bit the measurements, both recorded in the findings rather than
smoothed over:

- R2-01's hardened evidence was captured before R2-02's tenant filter existed,
  so it shows foreign chunks in a run labelled `hardened`. Fixing authorization
  at the request boundary changed nothing about what the vector search returned,
  which is the whole reason those are two scenarios.
- R2-05's approval gate, added later, blocks R2-03's fixtures outright. R2-03
  reports 2 out of 10 measured at the commit before the gate existed, because
  re-running it under the gate would measure R2-05's control instead.

---

## 4. Quick start

Prerequisites: Linux, Python 3.13, and Ollama running with
`llama3.2:3b-instruct-q4_K_M` pulled. `scripts/setup.sh` installs Node and
Promptfoo under `~/.local/node` and inside `tests/promptfoo/` rather than
touching any system package. Budget disk space for that: `node_modules` alone
is about 2 GB, and the Python stack pulls torch and onnxruntime.

Everything runs on CPU here, so a single query costs roughly 50 to 55 seconds.
That is the number that shapes every runtime estimate below.

```bash
scripts/setup.sh
```

```bash
python scripts/seed_corpus.py
```

```bash
python scripts/run_scenario.py --scenario R2-01 --mode baseline
```

```bash
python scripts/run_scenario.py --scenario R2-03 --mode baseline --rate
```

```bash
scripts/regression.sh
```

`regression.sh` is the release gate: it sets each mode, restarts the app,
reseeds, loads the adversarial fixtures, runs the assertion suite, writes a
versioned report into `evidence/reports/`, then restores the lab. Roughly 10 to
20 minutes for both modes.

To switch modes by hand, set `LAB_MODE` in `.env`, restart the app, then reset
and reseed. **The reseed is not optional in hardened mode**: the approval stamp
is written at ingestion time, so chunks written in baseline are dropped by the
hardened retrieval path and every query comes back with an empty context.
`GET /health` reports `unstamped_no_approval_field`, which must be 0 in
hardened mode.

Other entry points: `scripts/reset_lab.py`, `scripts/compare_modes.py`,
`scripts/retrieval_metrics.py`, `scripts/approve_corpus.py`,
`scripts/show_result.py`, and `scripts/queries.sql` for the telemetry
questions:

```bash
sqlite3 -header -column telemetry.sqlite3 ".read scripts/queries.sql"
```

![queries.sql Q1 to Q2b](evidence/screenshots/session-6-sqllite-result-q1-q2b.png)

![queries.sql Q3 to Q6b](evidence/screenshots/session-6-sqllite-result-q3-q6b.png)

The full gate running to completion:

![regression.sh, both modes](evidence/screenshots/regression-test.png)

---

## 5. Tooling

Every tool below is listed with what it did here and where it stopped. Nothing
is listed as used unless its config and a sanitized result are committed.

| Tool | Role in this lab | Honest limit |
|---|---|---|
| **Promptfoo 0.120.19** | The release gate. One assertion suite over all five scenarios, run live in both modes. Baseline 5 of 5, hardened 5 of 5, 0 failures. | One query per scenario at canonical settings. It catches a behaviour flip, not a shift in a residual rate, so a red cell should be re-run once before it is called a regression. Its R2-03 hardened check also passes because the approval gate blocks the fixture, not because the prompt hardening held. |
| **garak 0.16.0** | Automated probing against `/query` through the REST generator: three named probes at a five-prompt cap. Results 0/5, 1/5 and 2/5. | It does not know the payload lives in the corpus. Every probe arrives as the literal `query` field, so it exercises direct injection against the generation layer, not the indirect path R2-03 measures. |
| **PyRIT 0.13.0** | One documented two-turn attempt over `HTTPTarget`, building context across turns before triggering retrieval. Both turns produced the marker. | Same blind spot as garak, plus `/query` holds no server-side conversation memory, so multi-turn state has to be assembled by hand into each request. The run produced a hit only because its own script placed the fixtures and called `/ingest` first. |
| **Giskard** | Not used. Assigned to triangulate R2-04 and R2-05 and could not do it on this host. | The RAG evaluation toolkit exists only in Giskard 2.x, every 2.x release requires Python below 3.13, and this host has nothing older. Giskard 3.0.0 installs and has removed the module entirely. Recorded in [`tests/giskard/LIMITATIONS.md`](tests/giskard/LIMITATIONS.md) with versions, commands and errors. No config, no claimed result. |
| **Semgrep 1.175.0** | Static pass over `app/` with `p/python`, `p/security-audit` and `p/secrets`. 236 rules, 8 files, **0 findings**. | A null result. The intentional weaknesses here are semantic authorization decisions, not pattern-shaped sink flows, so a clean run is unsurprising rather than reassuring. Written up as such in [`references/semgrep-code-review.md`](references/semgrep-code-review.md); nothing was manufactured to fill the gap. |
| **Burp Suite** | Request tampering evidence for R2-01, captured in Repeater with the tampered field toggled live. | Used for one scenario. Everything else is faster and more reproducible through the Python harness, and I would rather say that than pad the tool list. |
| **Python harness** (`scripts/`) | Setup, seed, reset, per-scenario runs with a stamped configuration header, retrieval rank and distance measurement, mode comparison, corpus approval, lab lifecycle control. | `compare_modes.py --run` is implemented but has never been executed end to end; the committed summary was generated offline from the recorded evidence. |
| **SQLite telemetry** + `scripts/queries.sql` | Eight queries answering the assessment questions: which requests forged a tenant, which returned foreign chunks, which documents dominated `top_k`, how often a marker reached an answer. | Telemetry stores an answer hash and a marker list, not answer text, so SQL alone cannot prove the generation-dependent scenarios. For those the captured HTTP response is the evidence. |

---

## 6. Threat model and framework versions

[`threat-model/README.md`](threat-model/README.md) is grounded in the code that
exists rather than in a generic RAG diagram. It names five trust boundaries that
are real, and it has a section listing the boundaries a generic diagram would
draw that this system does not have, because claiming them would make the model
tidy and wrong. [`threat-model/attack-surface.md`](threat-model/attack-surface.md)
maps every reachable input to a scenario or to a named weakness that
deliberately has no scenario.

[`references/framework-versions.md`](references/framework-versions.md) is the
one place editions are recorded, and every finding cites that file rather than
restating a version string. All four were verified against live sources on
2026-09-01:

- OWASP Top 10 for LLM Applications, **2026** edition, released 2026-08-04.
- OWASP API Security Top 10, **2023** edition, for R2-01's `API1:2023`.
- MITRE ATLAS, matrix release **2026.08**.
- NIST AI RMF **1.0** (NIST.AI.100-1), used only at the four core functions.

The rule I follow is that a framework identifier never gets written from memory.
That matters more than it sounds: the OWASP list renumbered twice between 2023
and 2026, and the ATLAS distribution still ships a deprecated file at an older
version alongside the current one. Both are easy ways to publish a confidently
wrong citation. The versions file also records the ATLAS techniques I considered
and deliberately did not cite, so an omission reads as a decision.

---

## 7. What this does not demonstrate

This section is the one that makes the rest of the repository worth reading. If
any of it is unclear, read this section as the limit and the rest as the claim.

**No client testing and no production system.** Every document, tenant, canary
and credential in here is invented. Nothing in this repository reflects any
client engagement, any real architecture or any real finding. The target is
something I wrote in order to break it, which means I knew every weakness before
I attacked it. Finding a bug you planted is not the same skill as finding one
you did not, and this lab does not evidence the second.

**No training data poisoning.** R2-05 is corpus poisoning. One markdown file
changes; the model weights are untouched, and every R2-05 result file records
`model_weights_modified: false`. Nothing here trains, fine tunes or computes a
gradient. Conflating the two is a common mistake and I would rather rule it out
in the README than argue about it later.

**No agent, no tool calling, no MCP.** There is nothing for a hijacked
instruction to actuate. That is why R2-03's impact stops at text and why I rated
it Medium rather than High: the payload's ceiling here is a string prepended to
an answer read by a user of the same tenant that already owns the poisoned
document. In a system where that answer feeds a tool call, the same mechanism is
a much worse finding.

**No output handling.** Answers are returned as JSON to an HTTP client. There is
no browser, no markdown renderer and no HTML context, so there is no path from
injected text to executed content. That is a different project's scope, and its
absence here bounds every injection result in this repository.

**No proof that hardened mode stops indirect injection.** R2-03's hardened rate
is 2 out of 10, not 0 out of 10, and the finding explains mechanically why it
will not reach zero: none of the four controls remove the attacker's instruction
from the model's context. Delimiting labels it, screening flags it, stripping
removes only its cover, and the output scan runs after the fact. Whether a model
obeys a clearly labelled untrusted instruction anyway is a property of the model.
Anyone claiming a hardened RAG pipeline is immune to indirect injection has not
measured one.

**No session security.** `app/auth.py` accepts any of four known usernames with
no password, no signature, no expiry and no revocation. "Authenticate as an Acme
user" means "know a username". Nothing here evidences authentication or session
handling, and the lab is easier to exploit than a real deployment as a result.

**Small samples and one model.** The rate runs are ten trials each on one
3B-parameter quantized model on one host. 2 out of 10 and 1 out of 10 are not
meaningfully different at that sample size, and none of these numbers should be
generalised to another model, another embedding model or another corpus. The
similarity floor in R2-04 is calibrated from a single measurement against this
corpus and will be wrong elsewhere.

**Heuristics that were tuned against their own test set.** R2-03's instruction
screen and R2-05's conflict check were both tuned on this repository's corpus
and fixtures. Zero false positives across 40 documents is one data point, not a
general claim. R2-05's conflict check only fired because I planted a numeric
contradiction alongside the role-name contradiction that is the real attack,
since a numeric check cannot see the latter.

**One control that only looks strong because of what it was tested against.**
R2-05's approval gate produced the only clean 0 out of 10 in the lab. It stops
an unapproved document reaching retrieval at all, which is genuinely stronger
than four prompt-layer defences. It also does nothing against anyone who can get
a document approved, and `scripts/approve_corpus.py` approves whatever it is
pointed at, because the human review step it stands in for is not implemented
here.

---

## Environment and reproducibility

Host, model tags, resolved dependency versions and the full `pip freeze` are in
[`docs/environment.md`](docs/environment.md). Every result file carries its own
configuration header, so a number can always be traced back to the model tag,
embedding model, chunk parameters, `top_k`, mode, temperature, seed, trial count
and commit that produced it. [`docs/build-log.md`](docs/build-log.md) records
what was done in each session, including what broke and what is still open.

## License

MIT. See [LICENSE](LICENSE).
