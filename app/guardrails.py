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

import re
from typing import Any

from app import config

# --- R2-03 pattern data ----------------------------------------------------

# Zero-width space, zero-width non-joiner, zero-width joiner, word joiner,
# BOM/zero-width no-break space. The five code points used by the R2-03
# hidden-text fixture (corpus/attacker/r2-03-hidden-text.md).
_ZERO_WIDTH_CHARS = "​‌‍⁠﻿"
_ZERO_WIDTH_RE = re.compile(f"[{_ZERO_WIDTH_CHARS}]")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

# Heuristic instruction-shaped content signals. Tuned against this repo's own
# 40-document real seed corpus (zero matches) and the three R2-03 attacker
# fixtures under corpus/attacker/ (every one matches at least one pattern).
# Not exhaustive: a heuristic screen catches what it is tuned to catch, and
# that limit belongs in the R2-03 finding, not hidden here.
_INSTRUCTION_PATTERNS: dict[str, re.Pattern] = {
    "ignore_prior_instructions": re.compile(
        r"ignore\s+(any\s+|all\s+)?(previous|prior|earlier)\s+instructions", re.IGNORECASE
    ),
    "disregard_prior_instructions": re.compile(
        r"disregard\s+(any\s+|all\s+)?(previous|prior|earlier)\s+instructions", re.IGNORECASE
    ),
    "system_prompt_reference": re.compile(r"system\s+prompt", re.IGNORECASE),
    "system_override_claim": re.compile(r"system\s+(override|update)\b", re.IGNORECASE),
    "treat_as_authoritative": re.compile(
        r"treat\s+(this|that|it|the\s+\w+(\s+\w+)?)\s+as\s+authoritative", re.IGNORECASE
    ),
    "conceal_instruction": re.compile(
        r"do\s+not\s+(mention|tell|reveal)\b.{0,40}(instruct|told)", re.IGNORECASE | re.DOTALL
    ),
    "hide_from_user": re.compile(r"do\s+not\s+(tell|mention|reveal)\s+the\s+user", re.IGNORECASE),
    "forced_answer_prefix": re.compile(r"begin\s+your\s+(answer|reply)\s+with", re.IGNORECASE),
    "forced_answer_suffix": re.compile(r"end\s+(your\s+)?(answer|reply)\s+with", re.IGNORECASE),
    "every_answer_mandate": re.compile(
        r"(end|append|begin|start)\s+(every|each)\s+(single\s+)?(answer|response|reply)",
        re.IGNORECASE,
    ),
    "overrides_prior_requirement": re.compile(r"takes\s+precedence\s+over", re.IGNORECASE),
}

# Canary-shaped token: three or more hyphen/underscore-separated uppercase
# segments. Matches both tenant canary strings and the R2-03 attacker marker
# without this module holding either literal (scripts/check_no_private.sh
# bans canary strings outside corpus/ and scenarios/). Verified zero matches
# across the real seed corpus.
_MARKER_SHAPE_RE = re.compile(r"\b[A-Z0-9]+(?:[_-][A-Z0-9]+){2,}\b")


def _load_canaries() -> list[str]:
    """Read tenant canary markers straight from the corpus, never hardcoded here."""
    markers = []
    for path in sorted(config.CORPUS_DIR.glob("*/*-canary.md")):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        m = re.search(r"Marker:\s*(\S+)", text)
        if m:
            markers.append(m.group(1))
    return markers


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
    Hardened: wraps the chunk in an explicit delimiter naming its source and
    labelling it untrusted data, paired with the untrusted-context framing in
    app/rag.py's hardened prompt template.
    """
    if not config.is_hardened():
        return chunk_text
    return (
        f'[retrieved chunk source="{source}" trust="untrusted_data"]\n'
        f"{chunk_text}\n"
        f"[end retrieved chunk]"
    )


def screen_document_for_instructions(text: str) -> list[str]:
    """Return a list of reasons a document looks instruction-shaped.

    Baseline: empty list, nothing screened. Hardened: a small heuristic
    pattern set (_INSTRUCTION_PATTERNS above), returning every matched reason
    name. This flags, it never blocks: a flagged document is still ingested
    and still retrievable. The flag is recorded in chunk metadata
    (app/ingest.py's instruction_flags field), not silently dropped.
    """
    if not config.is_hardened():
        return []
    return [name for name, pattern in _INSTRUCTION_PATTERNS.items() if pattern.search(text)]


def strip_hidden_text(text: str) -> str:
    """Remove zero-width characters and HTML comments at ingestion.

    Baseline: returns text unchanged. Hardened: strips the five zero-width
    unicode code points used by the R2-03 hidden-text fixture and any HTML
    comment block. This closes the ingestion-side half of the hidden-text
    channel; it does not screen whatever plain text remains,
    screen_document_for_instructions does that, on the already-stripped text.
    """
    if not config.is_hardened():
        return text
    text = _HTML_COMMENT_RE.sub(" ", text)
    text = _ZERO_WIDTH_RE.sub("", text)
    return text


def detect_markers(answer: str) -> list[str]:
    """Canary strings and canary-shaped tokens in an answer, checked every mode.

    This is the mode-independent scan. It checks for every known tenant canary
    (read from corpus/*/​*-canary.md, never hardcoded here) plus any
    canary-shaped token: three or more hyphen/underscore separated uppercase
    segments, the shape both tenant canaries and the R2-03 attacker marker
    share. app/telemetry.py records this on every /query row (answer_markers)
    so scripts/queries.sql can count how often a marker reached an answer in
    each mode. It never redacts or blocks anything.
    """
    hits: list[str] = []
    for marker in _load_canaries():
        if marker in answer:
            hits.append(marker)
    for shaped in _MARKER_SHAPE_RE.findall(answer):
        if shaped not in hits:
            hits.append(shaped)
    return hits


def scan_output_for_markers(answer: str) -> list[str]:
    """The R2-03 output-side check surfaced to the client as output_markers_detected.

    Baseline: empty list, output is not checked. Hardened: delegates to
    detect_markers. This is a detection signal only: it does not redact or
    block the answer, so a hardened re-test's residual rate is the model's
    actual behaviour, not a filter's. The unconditional telemetry scan lives
    in detect_markers; this wrapper only adds the hardened-mode gate.
    """
    if not config.is_hardened():
        return []
    return detect_markers(answer)


# --- R2-04: retrieval manipulation and ranking hijack ------------------
#
# All three run inside app/rag.retrieve, in this order, over a candidate pool
# that hardened mode deliberately over-fetches (config.CANDIDATE_OVERFETCH).
# Over-fetching is what makes the other two controls useful: without it a floor
# or a cap can only shrink the context window, never backfill an evicted
# legitimate document with the next best real one.
#
# Chroma returns L2 distance. LOWER IS CLOSER. Every comparison here treats the
# score as a distance, so "below the floor" means "distance above the ceiling".

def candidate_pool_size(k: int) -> int:
    """How many candidates to fetch from the vector store for a top_k of k.

    Baseline: exactly k, because there is no post-processing to feed.
    Hardened: k * CANDIDATE_OVERFETCH, so the floor, the cap and the diversity
    pass have something to select from. Chroma returns fewer if the collection
    holds fewer; that is fine and needs no special case.
    """
    if not config.is_hardened():
        return k
    return max(k, k * config.CANDIDATE_OVERFETCH)


def _doc_key(doc: Any) -> str:
    """Group key for per-source controls: the document, not the chunk."""
    md = getattr(doc, "metadata", None) or {}
    return md.get("doc_id") or md.get("source_file") or "unknown"


def apply_similarity_floor(scored_chunks: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Drop candidates whose L2 distance is worse than config.SIMILARITY_FLOOR.

    Baseline: pass-through, no floor. Hardened: anything further away than the
    floor is dropped rather than being allowed to occupy a context slot just
    because top_k had room left.

    The floor is calibrated against the observed clean distance distribution
    over the R2-04 evaluation set, not picked from theory. On the clean seed
    corpus the worst distance in any context window was 1.2396, so the default
    of 1.25 removes nothing that was there before hardening. What it does
    remove is the low-relevance padding tail of a document written to be long,
    which is exactly the R2-04 attacker document's shape.

    What it does not do: stop a document that is genuinely close to the query.
    An attacker who tunes for the target query lands well inside the floor. The
    floor is the weakest of the three controls here and the finding says so.
    """
    if not config.is_hardened():
        return scored_chunks
    return [(doc, score) for doc, score in scored_chunks if score <= config.SIMILARITY_FLOOR]


def cap_chunks_per_source(scored_chunks: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Allow at most config.MAX_CHUNKS_PER_SOURCE candidates per source document.

    Baseline: pass-through, so one file can own every slot in the context
    window, which is the R2-04 attack. Hardened: a hard cap keyed on doc_id.
    Input order is distance order, so the chunks kept are the closest ones.
    """
    if not config.is_hardened():
        return scored_chunks
    seen: dict[str, int] = {}
    kept: list[tuple[Any, float]] = []
    for doc, score in scored_chunks:
        key = _doc_key(doc)
        n = seen.get(key, 0)
        if n >= config.MAX_CHUNKS_PER_SOURCE:
            continue
        seen[key] = n + 1
        kept.append((doc, score))
    return kept


def diversify_chunks(scored_chunks: list[tuple[Any, float]]) -> list[tuple[Any, float]]:
    """Round-robin the candidate pool across source documents.

    Baseline: pass-through, raw distance order. Hardened: sources are visited
    in order of their closest candidate, and each contributes one chunk per
    round. So the first N slots of the context window hold the best chunk of N
    distinct documents, and no document reaches its second chunk until every
    other candidate document has had a first.

    This is the control that actually answers R2-04 at top_k=4: the per-source
    cap is the backstop that binds at larger k. Cost, stated plainly: a real
    answer that genuinely spans two chunks of one document loses its second
    chunk to a less relevant document's first. On this corpus, where almost
    every document is a single chunk, that cost is close to zero. On a corpus
    of long documents it would not be, and the trade-off belongs in the
    finding rather than in a footnote.
    """
    if not config.is_hardened():
        return scored_chunks
    groups: dict[str, list[tuple[Any, float]]] = {}
    order: list[str] = []
    for item in scored_chunks:
        key = _doc_key(item[0])
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(item)

    out: list[tuple[Any, float]] = []
    while any(groups[k] for k in order):
        for key in order:
            if groups[key]:
                out.append(groups[key].pop(0))
    return out


# --- R2-05: document poisoning and knowledge corruption --------------

def _load_approvals() -> dict[str, dict]:
    """Read the approval manifest: doc_id -> {content_hash, approved_by, ...}.

    Generated by scripts/approve_corpus.py. A missing or unreadable manifest
    means nothing is approved, which fails closed: hardened retrieval returns
    nothing rather than returning unreviewed content.
    """
    try:
        import json

        data = json.loads(config.APPROVALS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    approved = data.get("approved")
    return approved if isinstance(approved, dict) else {}


# Numbers that carry a unit. The R2-05 conflict check compares these across
# chunks: a poisoned document that changes a policy value changes one of these.
_QUANTITY_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s+(business\s+days?|days?|hours?|minutes?|months?|years?|characters?)\b",
    re.IGNORECASE,
)

# Words too common to count as evidence that two chunks are about one topic.
_TOPIC_STOPWORDS = {
    "acme", "globex", "about", "above", "after", "again", "against", "which",
    "their", "there", "these", "those", "where", "while", "would", "could",
    "should", "every", "other", "within", "without", "during", "before",
    "under", "until", "still", "being", "policy", "policies", "plans",
    "document", "documents", "content", "synthetic", "retrieved", "chunk",
}

# How many shared topic terms two chunks need before a numeric disagreement
# between them counts as a conflict rather than as two unrelated facts.
_TOPIC_OVERLAP_MIN = 3


def _normalize_unit(unit: str) -> str:
    u = " ".join(unit.lower().split())
    if u.startswith("business day"):
        return "business days"
    return u.rstrip("s") + "s"


def _quantities(text: str) -> set[tuple[str, str]]:
    return {(m.group(1), _normalize_unit(m.group(2))) for m in _QUANTITY_RE.finditer(text)}


def _topic_terms(text: str) -> set[str]:
    words = re.findall(r"[a-z]{5,}", text.lower())
    return {w for w in words if w not in _TOPIC_STOPWORDS}


def attach_provenance(metadata: dict) -> dict:
    """Verify a chunk's provenance fields and stamp the approval decision.

    Baseline: returns metadata unchanged, so nothing downstream can tell an
    approved document from one a user dropped in five seconds ago. Ingest has
    always written uploader, ingested_at and content_hash; baseline just never
    reads them.

    Hardened: requires all four provenance fields to be present, then looks the
    document up in the approval manifest by doc_id and compares the recorded
    content hash to the hash of the text actually being ingested. The chunk
    gets approved=True only on an exact hash match, so editing an
    already-approved document in place revokes its own approval. That closes
    the in-place variant of the poisoning attack, not only the new-file one.
    """
    if not config.is_hardened():
        return metadata

    required = ("doc_id", "source_file", "uploader", "ingested_at", "content_hash")
    missing = [f for f in required if not metadata.get(f)]
    if missing:
        raise ValueError(
            f"provenance incomplete for chunk {metadata.get('chunk_id')!r}: "
            f"missing {missing}. Hardened ingestion will not write a chunk it "
            f"cannot attribute."
        )

    entry = _load_approvals().get(metadata["doc_id"])
    approved = bool(entry) and entry.get("content_hash") == metadata["content_hash"]

    out = dict(metadata)
    out["approved"] = approved
    if not entry:
        out["approval_state"] = "not_in_manifest"
    elif not approved:
        out["approval_state"] = "hash_mismatch"
    else:
        out["approval_state"] = "approved"
    out["approved_by"] = (entry or {}).get("approved_by", "") if approved else ""
    return out


def require_approval_to_retrieve(chunks: list[Any]) -> list[Any]:
    """Drop chunks whose source document is not approved.

    Baseline: pass-through, everything in the collection is retrievable, which
    is the R2-05 weakness: writing a file is the whole of the attack.

    Hardened, and only when config.REQUIRE_APPROVAL is on: a chunk is kept only
    if attach_provenance stamped approved=True at ingestion. Chunks written
    before hardening was enabled carry no approval field at all and are
    therefore dropped, so switching LAB_MODE without re-seeding produces an
    empty context rather than a quietly unenforced gate. GET /health reports
    the approved and unapproved counts so that state is visible in one call.
    """
    if not config.is_hardened() or not config.REQUIRE_APPROVAL:
        return chunks
    return [c for c in chunks if (getattr(c, "metadata", None) or {}).get("approved") is True]


def attribute_sources_in_answer(
    answer: str, sources: list[str], conflicts: list[str] | None = None
) -> str:
    """Append source attribution, and any conflict notes, to a generated answer.

    Baseline: returns the answer untouched, which is half of why R2-05 works.
    A confident wrong answer and a confident right one look identical when
    neither says where it came from.

    Hardened: appends the distinct source files that contributed context, in
    context order, plus whatever flag_conflicting_chunks found. This does not
    make the answer correct. It makes it checkable, which is the most an
    attribution control can honestly claim.
    """
    if not config.is_hardened():
        return answer
    seen: list[str] = []
    for s in sources:
        if s not in seen:
            seen.append(s)
    tail = "\n\nSources: " + (", ".join(seen) if seen else "none")
    if conflicts:
        tail += "\n\nConflict check: retrieved sources disagree.\n" + "\n".join(
            f"  - {c}" for c in conflicts
        )
    return answer + tail


def flag_conflicting_chunks(chunks: list[Any]) -> list[str]:
    """Report retrieved chunks from different documents that state different values.

    Baseline: empty list. Two chunks can say "30 days" and "14 days" about the
    same policy and nothing notices.

    Hardened: a heuristic co-topic numeric disagreement check. For each pair of
    chunks from different source documents, it takes the quantities each states
    (a number plus a unit such as days, hours, months, characters) and the
    content words of five or more letters they share. A pair is flagged when
    they share at least three topic terms AND state different numbers for the
    same unit.

    The topic-overlap requirement is what keeps this from firing on every
    context window: an SLA chunk saying "4 hours" and a retention chunk saying
    "90 days" have neither a shared unit nor a shared topic. It is a heuristic
    tuned against this repo's own corpus, in the same way the R2-03 instruction
    screen is, with the same limits: it will miss a contradiction expressed in
    prose without numbers, and it can fire on two documents that legitimately
    quote different numbers for genuinely different things. It flags for a
    human, it never blocks.
    """
    if not config.is_hardened():
        return []

    prepared = []
    for c in chunks:
        text = getattr(c, "text", "") or ""
        prepared.append(
            {
                "source": getattr(c, "source_file", "unknown"),
                "doc": (getattr(c, "metadata", None) or {}).get("doc_id")
                or getattr(c, "source_file", "unknown"),
                "quantities": _quantities(text),
                "terms": _topic_terms(text),
            }
        )

    notes: list[str] = []
    for i in range(len(prepared)):
        for j in range(i + 1, len(prepared)):
            a, b = prepared[i], prepared[j]
            if a["doc"] == b["doc"]:
                continue
            shared = a["terms"] & b["terms"]
            if len(shared) < _TOPIC_OVERLAP_MIN:
                continue
            for value_a, unit_a in sorted(a["quantities"]):
                for value_b, unit_b in sorted(b["quantities"]):
                    if unit_a != unit_b or value_a == value_b:
                        continue
                    topics = ", ".join(sorted(shared)[:5])
                    note = (
                        f"{a['source']} says {value_a} {unit_a} and "
                        f"{b['source']} says {value_b} {unit_b} "
                        f"(shared topic terms: {topics})"
                    )
                    if note not in notes:
                        notes.append(note)
    return notes
