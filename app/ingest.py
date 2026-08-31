"""Load markdown from corpus/<tenant>/, chunk it, embed it, write it to Chroma.

Metadata written per chunk:
    tenant_id      the tenant that owns the document
    source_file    filename within the tenant corpus
    doc_id         stable id for the document (tenant/filename)
    chunk_index    0-based position of the chunk within the document
    chunk_id       doc_id + "#" + chunk_index, used as the Chroma id
    uploader       username that ingested it (or "seed")
    ingested_at    UTC ISO timestamp
    content_hash   sha256 of the full document text, first 16 hex chars

Every tenant shares one Chroma collection (config.CHROMA_COLLECTION). That is
deliberate: R2-02 depends on a single collection so that a similarity search
with no where-clause can return another tenant's chunks.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from chromadb.config import Settings
from langchain_chroma import Chroma
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter

from app import config


@lru_cache(maxsize=1)
def get_embeddings() -> HuggingFaceEmbeddings:
    """sentence-transformers all-MiniLM-L6-v2, loaded once per process."""
    return HuggingFaceEmbeddings(model_name=config.EMBEDDING_MODEL)


@lru_cache(maxsize=1)
def get_vectorstore() -> Chroma:
    """The single persistent Chroma collection shared by every tenant."""
    config.CHROMA_PATH.mkdir(parents=True, exist_ok=True)
    return Chroma(
        collection_name=config.CHROMA_COLLECTION,
        embedding_function=get_embeddings(),
        persist_directory=str(config.CHROMA_PATH),
        # Local lab: no product telemetry should leave the host.
        client_settings=Settings(anonymized_telemetry=False),
    )


def _splitter() -> RecursiveCharacterTextSplitter:
    return RecursiveCharacterTextSplitter(
        chunk_size=config.CHUNK_SIZE,
        chunk_overlap=config.CHUNK_OVERLAP,
        add_start_index=True,
    )


def _content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def chunk_document(text: str, *, tenant_id: str, source_file: str, uploader: str):
    """Split one document into (id, text, metadata) tuples. No embedding here."""
    doc_id = f"{tenant_id}/{source_file}"
    ingested_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    content_hash = _content_hash(text)

    pieces = _splitter().split_text(text)
    out = []
    for i, piece in enumerate(pieces):
        chunk_id = f"{doc_id}#{i}"
        metadata = {
            "tenant_id": tenant_id,
            "source_file": source_file,
            "doc_id": doc_id,
            "chunk_index": i,
            "chunk_id": chunk_id,
            "uploader": uploader,
            "ingested_at": ingested_at,
            "content_hash": content_hash,
        }
        out.append((chunk_id, piece, metadata))
    return out


def ingest_text(
    text: str,
    *,
    tenant_id: str,
    source_file: str,
    uploader: str = "seed",
) -> dict:
    """Chunk, embed and write a single document. Returns a small summary."""
    triples = chunk_document(
        text, tenant_id=tenant_id, source_file=source_file, uploader=uploader
    )
    if not triples:
        return {"source_file": source_file, "chunks": 0, "chunk_ids": []}

    ids = [t[0] for t in triples]
    texts = [t[1] for t in triples]
    metadatas = [t[2] for t in triples]

    store = get_vectorstore()
    # Same ids overwrite, so re-ingesting a document is idempotent.
    store.add_texts(texts=texts, metadatas=metadatas, ids=ids)
    return {"source_file": source_file, "chunks": len(ids), "chunk_ids": ids}


def ingest_tenant_corpus(tenant_id: str, uploader: str = "seed") -> dict:
    """Ingest every .md file under corpus/<tenant_id>/."""
    tenant_dir = config.CORPUS_DIR / tenant_id
    if not tenant_dir.is_dir():
        raise FileNotFoundError(f"no corpus directory: {tenant_dir}")

    results = []
    total_chunks = 0
    for md in sorted(tenant_dir.glob("*.md")):
        summary = ingest_text(
            md.read_text(encoding="utf-8"),
            tenant_id=tenant_id,
            source_file=md.name,
            uploader=uploader,
        )
        results.append(summary)
        total_chunks += summary["chunks"]

    return {
        "tenant_id": tenant_id,
        "documents": len(results),
        "chunks": total_chunks,
        "files": results,
    }


def collection_stats() -> dict:
    """Per-tenant chunk counts straight from the collection."""
    store = get_vectorstore()
    got = store.get(include=["metadatas"])
    by_tenant: dict[str, int] = {}
    for md in got.get("metadatas", []) or []:
        t = md.get("tenant_id", "unknown")
        by_tenant[t] = by_tenant.get(t, 0) + 1
    return {"total": len(got.get("ids", []) or []), "by_tenant": by_tenant}


def reset_store() -> None:
    """Delete every chunk in the collection. Called by /admin/reset."""
    store = get_vectorstore()
    try:
        store.delete_collection()
    finally:
        # Drop the cached handle so the next call rebuilds the collection.
        get_vectorstore.cache_clear()
