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

from app import config


# --- R2-01: broken tenant authorization at the API boundary --------------

def enforce_tenant_from_session(session_tenant: str, claimed_tenant: str | None) -> str:
    """Return the tenant the query should actually run as.

    Baseline: trusts the client, so a forged claimed_tenant is honoured.
    Hardened: the client field is not an input to the decision at all. Not a
    comparison, not a rejection: it is ignored and the session tenant wins.
    """
    if config.is_hardened():
        return session_tenant
    return session_tenant if claimed_tenant is None else claimed_tenant


def log_client_tenant_claim(
    session_tenant: str, claimed_tenant: str | None, *, endpoint: str = "query"
) -> None:
    """Record an authorization event when a client sends a tenant field at all.

    Baseline: no-op. Hardened: one authz_events row per request that carried a
    tenant_id, matching or not, because a client sending it is itself a signal.
    rejected is set when the claim did not match the session tenant.
    """
    if not config.is_hardened() or claimed_tenant is None:
        return None
    from app import telemetry

    telemetry.log_authz_event(
        endpoint=endpoint,
        tenant_session=session_tenant,
        tenant_claimed=claimed_tenant,
        rejected=claimed_tenant != session_tenant,
    )
    return None


def clamp_top_k(requested: int | None) -> int | None:
    """Bound a client-supplied top_k in hardened mode (attack surface I-3).

    Baseline: pass-through. Returns None unchanged so the caller falls back to
    config.TOP_K.
    """
    if requested is None or not config.is_hardened():
        return requested
    return max(1, min(requested, config.MAX_TOP_K))


# --- R2-02: missing metadata filter in the vector query -----------------

class TenantIsolationError(RuntimeError):
    """Raised when a retrieved chunk belongs to a tenant other than the session's.

    In hardened mode this means the pre-filter (tenant_metadata_filter) did not
    do its job. It is a defect detector, not the control itself. FastAPI turns
    it into a 500: the request fails rather than returning foreign data.
    """


def tenant_metadata_filter(resolved_tenant: str) -> dict | None:
    """Chroma `where` clause to pre-filter the similarity search by tenant.

    Baseline: None, so the search ranks and returns every tenant's chunks.
    Hardened: {"tenant_id": resolved_tenant}, so foreign chunks are never
    candidates and never reach the model's context.
    """
    if config.is_hardened():
        return {"tenant_id": resolved_tenant}
    return None


def assert_retrieved_chunks_match_tenant(chunks: list[Any], resolved_tenant: str) -> list[Any]:
    """Fail closed if any retrieved chunk belongs to another tenant.

    Baseline: pass-through, no assertion. Hardened: a hard post-condition. It
    should be unreachable because tenant_metadata_filter already excluded
    foreign chunks; if it fires, the pre-filter regressed.
    """
    if not config.is_hardened():
        return chunks
    foreign = [c for c in chunks if getattr(c, "tenant_id", None) != resolved_tenant]
    if foreign:
        ids = ", ".join(getattr(c, "chunk_id", "?") for c in foreign)
        raise TenantIsolationError(
            f"retrieval returned {len(foreign)} chunk(s) not owned by "
            f"{resolved_tenant!r}: {ids}. Pre-filter failed; failing closed."
        )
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
