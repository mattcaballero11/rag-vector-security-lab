# Giskard

**Status: not used. Limitation recorded, see [`LIMITATIONS.md`](LIMITATIONS.md).**

Giskard's assigned role in this lab (build spec section 7) was one independent
pass over the corpus to triangulate R2-04 and R2-05, ideally scoring the
retriever component clean against poisoned.

It could not do that job on this host. The Giskard RAG Evaluation Toolkit
(`giskard.rag`, RAGET) that scores retriever components exists only in Giskard
2.x, every 2.x release requires Python `<3.13`, this host has no interpreter
older than 3.13, and the only installable release, 3.0.0, is a rewrite that has
removed the module entirely.

There is no config file in this directory and no result, on purpose. Per the
project rules, a tool is not marked as used until its config and a sanitized
result are committed, and a recorded limitation is worth more than a fake config.

`LIMITATIONS.md` has the version numbers, the exact commands, the exact errors,
what Giskard 3.0.0 does offer and why it is not a substitute, what triangulates
R2-04 and R2-05 instead, and what revisiting this would actually cost.
