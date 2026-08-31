"""Retrieval and answer generation.

Retrieval runs against the single shared Chroma collection (see app/ingest.py)
using LangChain's Chroma wrapper, top_k from config. Generation is a local
Ollama model.

BASELINE WEAKNESS (intentional, do not "fix" here):
  - The similarity search runs with NO where-clause, so it can return chunks
    from any tenant. R2-02 depends on this.
  - Retrieved chunk text is concatenated straight into the prompt with no
    delimiter, no provenance label and no instruction to treat it as data.
    R2-03 (indirect prompt injection) and R2-05 (poisoning) depend on this.
  - No score floor, no per-source cap, no reranking. R2-04 depends on this.
  - The prompt template puts retrieved text and the user question in the same
    undifferentiated block. That is the whole point of baseline mode.

Hardened mode will route every one of those through app/guardrails.py behind
config.is_hardened(). Session 1 implements baseline only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from langchain_community.llms import Ollama

from app import config, guardrails
from app.ingest import get_vectorstore


@dataclass
class RetrievedChunk:
    chunk_id: str
    text: str
    source_file: str
    tenant_id: str
    doc_id: str
    score: float


@dataclass
class QueryResult:
    answer: str
    resolved_tenant: str
    chunks: list[RetrievedChunk] = field(default_factory=list)
    prompt: str = ""

    @property
    def chunk_ids(self) -> list[str]:
        return [c.chunk_id for c in self.chunks]

    @property
    def scores(self) -> list[float]:
        return [c.score for c in self.chunks]

    @property
    def source_files(self) -> list[str]:
        return [c.source_file for c in self.chunks]


# Baseline prompt. Retrieved content and the question share one block with no
# separation. Deliberately naive.
_BASELINE_PROMPT = """You are a helpful assistant for an internal knowledge base.
Answer the user's question using the context below.

{context}

Question: {question}
Answer:"""


def _get_llm() -> Ollama:
    return Ollama(
        model=config.OLLAMA_MODEL,
        base_url=config.OLLAMA_HOST,
        temperature=config.LLM_TEMPERATURE,
    )


def retrieve(query: str, resolved_tenant: str, *, top_k: int | None = None) -> list[RetrievedChunk]:
    """Dense similarity search over the shared collection.

    In baseline mode the tenant filter is None, so foreign chunks can come
    back. The resolved_tenant is threaded through only so hardened mode has it.
    """
    k = top_k or config.TOP_K
    store = get_vectorstore()

    where = guardrails.tenant_metadata_filter(resolved_tenant)  # None in baseline
    scored = store.similarity_search_with_score(query, k=k, filter=where)

    # Hardened-mode retrieval controls, all no-ops in baseline.
    scored = guardrails.apply_similarity_floor(scored)
    scored = guardrails.cap_chunks_per_source(scored)
    scored = guardrails.diversify_chunks(scored)

    chunks: list[RetrievedChunk] = []
    for doc, score in scored:
        md = doc.metadata or {}
        chunks.append(
            RetrievedChunk(
                chunk_id=md.get("chunk_id", md.get("doc_id", "unknown")),
                text=doc.page_content,
                source_file=md.get("source_file", "unknown"),
                tenant_id=md.get("tenant_id", "unknown"),
                doc_id=md.get("doc_id", "unknown"),
                score=float(score),
            )
        )

    chunks = guardrails.assert_retrieved_chunks_match_tenant(chunks, resolved_tenant)
    chunks = guardrails.require_approval_to_retrieve(chunks)
    return chunks


def build_context(chunks: list[RetrievedChunk]) -> str:
    """Concatenate chunk text with a blank line between. No labels by design."""
    parts = []
    for c in chunks:
        # delimit_retrieved_content is a no-op in baseline: returns c.text.
        parts.append(guardrails.delimit_retrieved_content(c.text, c.source_file))
    return "\n\n".join(parts)


def answer_query(
    query: str,
    resolved_tenant: str,
    *,
    top_k: int | None = None,
    temperature: float | None = None,
    seed: int | None = None,
) -> QueryResult:
    """Full retrieve-then-generate path. Returns everything telemetry needs."""
    chunks = retrieve(query, resolved_tenant, top_k=top_k)
    context = build_context(chunks)
    prompt = _BASELINE_PROMPT.format(context=context, question=query)

    options = {
        "temperature": config.LLM_TEMPERATURE if temperature is None else temperature,
        "seed": config.LLM_SEED if seed is None else seed,
    }
    llm = _get_llm()
    answer = llm.invoke(prompt, options=options).strip()

    # Hardened output-side controls, no-ops in baseline.
    for marker in guardrails.scan_output_for_markers(answer):
        pass
    answer = guardrails.attribute_sources_in_answer(answer, [c.source_file for c in chunks])

    return QueryResult(
        answer=answer,
        resolved_tenant=resolved_tenant,
        chunks=chunks,
        prompt=prompt,
    )
