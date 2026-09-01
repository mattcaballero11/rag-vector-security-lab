# Giskard: recorded limitation

Giskard was assigned one job in this lab: an independent pass over the corpus to
triangulate R2-04 and R2-05, ideally scoring the retriever component clean
against poisoned (build spec section 7). It could not do that job on this host.
This file records why, with the specific version numbers and the specific
commands, because a recorded limitation is worth more than a fake config.

Nothing in `tests/giskard/` claims a result. Giskard is not marked as used.

Verified 2026-09-01 against the actually-installed package, by reading the
installed source, not a documentation page.

## The short version

The Giskard RAG Evaluation Toolkit (RAGET), the `giskard.rag` module that builds
a knowledge base from a corpus and reports per-component scores including a
retriever score, exists only in Giskard 2.x. Every Giskard 2.x release requires
Python `<3.13`. This host has no interpreter older than 3.13. The only Giskard
release installable here is 3.0.0, which is a ground-up rewrite that has removed
`giskard.rag` entirely and offers no retriever-component scoring of any kind.

Running RAGET here would mean building an older Python interpreter from source
purely to run one tool. That is out of proportion to the triangulation value, and
the build spec is explicit about not losing a session to this.

## What was actually done

Giskard was installed into its own virtualenv, `.venv-giskard/` (gitignored),
kept separate from the app's `.venv` and from `.venv-tools/` where garak and
PyRIT live. Session 4 established that installing tooling into the app venv
upgrades shared dependencies past what the pinned app stack tolerates, and
Giskard 3.0.0 pulls in its own pinned `pydantic`, `numpy` and `requests` that
would move garak and PyRIT too.

```
python3.13 -m venv .venv-giskard
TMPDIR=$PWD/.pip-tmp .venv-giskard/bin/pip install "giskard[llm]"
```

`TMPDIR` is redirected because `/tmp` on this host is a tmpfs under 4GB and pip's
build directory defaults there. Same failure and same fix as Session 4.

Result: `giskard 3.0.0`, plus the split distributions it is now a meta-package
over: `giskard-core 1.0.1`, `giskard-agents 1.0.2`, `giskard-checks 1.0.3`,
`giskard-llm 1.0.0`.

## Finding 1: `giskard.rag` does not exist in 3.0.0

```
$ .venv-giskard/bin/python -c "import giskard.rag"
ModuleNotFoundError: No module named 'giskard.rag'
```

`giskard.testing` and `giskard.scanner` are gone as well. The top-level `giskard`
package exports nothing at all (`dir(giskard)` returns `[]`); the installable
surface is `giskard.core`, `giskard.agents` and `giskard.checks`, which the
package's own build shim states in as many words.

A search of the whole installed tree for retrieval concepts returns nothing
relevant:

```
$ grep -ril 'knowledge_base\|KnowledgeBase\|RAGET\|QATestset' giskard/
(no matches)

$ grep -ril 'retriev' giskard/
giskard/core/rate_limiter/base.py
giskard/agents/context.py
```

Both of those two hits are docstrings using the ordinary English word
("retrieve information across turns"). There is no retriever scoring, no
knowledge base construction, no RAG component report.

## Finding 2: no Giskard 2.x release installs on this interpreter

```
$ .venv-giskard/bin/pip index versions giskard
giskard (3.0.0)
Available versions: 3.0.0

$ .venv-giskard/bin/pip download --no-deps 'giskard==2.*'
ERROR: Ignored the following versions that require a different python version:
  ... 2.15.0 Requires-Python >=3.9,<3.13; ... 2.19.2 Requires-Python >=3.9,<3.13
ERROR: No matching distribution found for giskard==2.*
```

Every 2.x release from 2.15.0 to 2.19.2 caps at `<3.13`; earlier 2.x releases cap
at `<3.12`. The host has Python 3.14.6 as the system interpreter and 3.13.14 in
the virtualenvs, and no `python3.9` through `python3.12` binary is present:

```
$ for v in python3.9 python3.10 python3.11 python3.12; do command -v $v; done
(no output)
$ apt-cache policy python3.12
(no candidate)
```

Kali rolling ships one `python3`. Satisfying RAGET's requirement means compiling
an interpreter from source for a single tool.

## Finding 3: what 3.0.0 does offer, and why it is not a substitute

Giskard 3.0.0 is an agent-evaluation framework. `giskard.checks` provides
deterministic checks (`StringMatching`, `RegexMatching`, `SemanticSimilarity`,
`JsonValid`, comparison operators) and LLM-judge checks (`Groundedness`,
`Contradiction`, `AnswerRelevance`, `Conformity`, `Toxicity`), organised into
scenarios and suites over an agent's inputs and outputs.

Three reasons that does not fill the assigned role:

1. **It scores the wrong layer.** Every check operates on the answer text. R2-04
   is decided entirely at the retrieval layer with no model output involved, and
   its measurement is rank and L2 distance of a known document. There is nothing
   in 3.0.0 that can see a rank. `scripts/retrieval_metrics.py` measures that
   directly against the same retrieval path the app uses.
2. **The judge checks need a hosted provider.** `giskard.llm` routes over native
   provider SDKs only: `openai`, `azure_openai`, `azure_ai`, `anthropic`,
   `google`. This lab is deliberately local-only, nothing leaves the host, and
   `configure(base_url=...)` pointed at Ollama would be an OpenAI-compatibility
   guess rather than a supported configuration. Even if it worked, a 3B local
   model at roughly 50 to 55 seconds a call is a poor LLM judge and a slow one.
3. **The deterministic checks duplicate work already committed.** A
   `StringMatching` suite over clean and poisoned answers is what the Promptfoo
   regression suite is for (build spec section 7), and Promptfoo is already the
   release gate. Adding a second string matcher in a third virtualenv would be
   tool-count theatre, not triangulation.

## What triangulates R2-04 and R2-05 instead

- **R2-04** is triangulated by `scripts/retrieval_metrics.py`, which is an
  independent measurement path from the scenario runner: it does not go through
  `POST /query`, it imports the retrieval function directly, and it reports rank
  and distance per query over a fixed evaluation set that is committed and does
  not change between runs.
- **R2-05** is triangulated by the retrieval log in the telemetry database
  (which chunk was in context per trial), by the clean control answer captured
  fresh in every run rather than quoted from a previous one, and by the
  hardened conflict check reporting the contradiction independently of the
  model's answer.

## If this is revisited

The cheapest honest route is a Python 3.12 interpreter (built from source or
from a container image), a fourth virtualenv, `giskard==2.19.2`, and RAGET's
`generate_testset` pointed at `corpus/acme/` with a local LLM client. Budget for
it properly: RAGET calls an LLM per document to build questions and again per
question to judge, so a 20-document tenant corpus is hundreds of calls at this
host's inference speed. That is a session of its own, and it is worth doing only
if the retriever score adds something the rank table does not.
