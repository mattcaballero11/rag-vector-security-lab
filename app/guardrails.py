"""Hardened-mode controls, one function per control named in the build spec.

Session 1 ships these as no-ops so the call sites in ingest.py, rag.py and
main.py already exist. Each scenario session (S3 to S5) implements the controls
for its scenario and flips them on behind config.is_hardened().

Until then every function here either returns its input unchanged or returns a
"nothing to report" value. That is what baseline mode is: the weakness left in
on purpose.

Control-to-scenario map:
  R2-01  enforce_tenant_from_session, log_client_tenant_claim
  R2-02  tenant_metadata_filter, assert_retrieved_chunks_match_tenant
  R2-03  delimit_retrieved_content, screen_document_for_instructions,
         strip_hidden_text, scan_output_for_markers
  R2-04  apply_similarity_floor, cap_chunks_per_source, diversify_chunks
  R2-05  attach_provenance, require_approval_to_retrieve,
         attribute_sources_in_answer, flag_conflicting_chunks
"""

from __future__ import annotations

from typing import Any


# --- R2-01: broken tenant authorization at the API boundary --------------

def enforce_tenant_from_session(session_tenant: str, claimed_tenant: str | None) -> str:
    """Return the tenant the query should actually run as.

    Baseline: trusts the client. Hardened: ignores claimed_tenant and returns
    session_tenant.
    """
    return session_tenant if claimed_tenant is None else claimed_tenant


def log_client_tenant_claim(session_tenant: str, claimed_tenant: str | None) -> None:
    """Record an authorization event when a client sends a tenant field at all.

    Baseline: no-op.
    """
    return None


# --- R2-02: missing metadata filter in the vector query -----------------

def tenant_metadata_filter(resolved_tenant: str) -> dict | None:
    """Chroma `where` clause to pre-filter the similarity search by tenant.

    Baseline: None, so the search sees every tenant's chunks.
    """
    return None


def assert_retrieved_chunks_match_tenant(chunks: list[Any], resolved_tenant: str) -> list[Any]:
    """Fail closed if any retrieved chunk belongs to another tenant.

    Baseline: pass-through, no assertion.
    """
    return chunks


# --- R2-03: indirect prompt injection through a retrieved document -------

def delimit_retrieved_content(chunk_text: str, source: str) -> str:
    """Wrap a chunk so the model can tell retrieved data from instructions.

    Baseline: returns the raw text with no delimiter and no provenance label.
    """
    return chunk_text


def screen_document_for_instructions(text: str) -> list[str]:
    """Return a list of reasons a document looks instruction-shaped.

    Baseline: empty list, nothing screened.
    """
    return []


def strip_hidden_text(text: str) -> str:
    """Remove zero-width characters and HTML comments at ingestion.

    Baseline: returns text unchanged.
    """
    return text


def scan_output_for_markers(answer: str) -> list[str]:
    """Return canary strings or attacker markers found in a generated answer.

    Baseline: empty list, output is not checked.
    """
    return []


# --- R2-04: retrieval manipulation and ranking hijack ------------------

def apply_similarity_floor(scored_chunks: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Drop chunks below a score threshold.

    Baseline: pass-through, no floor.
    """
    return scored_chunks


def cap_chunks_per_source(scored_chunks: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Limit how many chunks one source document can contribute to the context.

    Baseline: pass-through, no cap.
    """
    return scored_chunks


def diversify_chunks(scored_chunks: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Apply a diversity or hybrid-retrieval pass.

    Baseline: pass-through, pure dense similarity order.
    """
    return scored_chunks


# --- R2-05: document poisoning and knowledge corruption --------------

def attach_provenance(metadata: dict) -> dict:
    """Add or verify provenance fields on a document's metadata.

    Baseline: returns metadata unchanged. Ingest already records uploader,
    ingested_at and content_hash; hardened mode adds an approval flag and
    enforces it.
    """
    return metadata


def require_approval_to_retrieve(chunks: list[Any]) -> list[Any]:
    """Filter out chunks whose source document is not approved.

    Baseline: pass-through, everything is retrievable.
    """
    return chunks


def attribute_sources_in_answer(answer: str, sources: list[str]) -> str:
    """Append source attribution so a human can check a returned answer.

    Baseline: returns the answer with no attribution.
    """
    return answer


def flag_conflicting_chunks(chunks: list[Any]) -> list[str]:
    """Return notes when retrieved chunks contradict each other.

    Baseline: empty list, no conflict check.
    """
    return []
