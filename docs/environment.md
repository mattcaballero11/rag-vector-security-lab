# Environment

Stub. Fill in after the environment is built and the smoke test passes (S1).
Every value here is also stamped into individual result files; this page is the
single place to see the whole environment at once.

## Host

- Machine: Kali Linux VM (local only, nothing leaves the host)
- OS version:
- Python version:
- Virtualenv path:

## Models

- Ollama version:
- Ollama host:
- LLM model tag (name:tag):
- Embedding model:
- Default temperature / seed for canonical runs: 0 / 42
- Rate-run settings: temperature 0.7, n = 10

## Retrieval

- Vector store: ChromaDB (persistent, local)
- Chroma path:
- Chunk size / overlap:
- top_k:
- Collection layout (single collection vs per-tenant):

## Pinned dependencies

Paste `pip freeze` output here once the environment runs cleanly.

```
```

## Framework identifiers

Verified framework editions live in `references/framework-versions.md` (created
in S2). Do not copy version strings from memory into findings.

## Notes / deviations

-
