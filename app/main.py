"""FastAPI routes for the lab target.

Endpoints:
    POST /login          username -> mock session token (+ resolved tenant)
    POST /ingest         ingest a tenant's corpus/<tenant>/ directory
    POST /query          retrieve + answer
    POST /admin/reset    wipe Chroma, telemetry and sessions
    GET  /health         configuration snapshot

Run from the repo root:
    uvicorn app.main:app --reload
"""

from __future__ import annotations

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app import auth, config, guardrails, ingest, rag, telemetry

app = FastAPI(title="rag-vector-security-lab target", version="1.0.0")


@app.on_event("startup")
def _startup() -> None:
    telemetry.init_db()


# --- request models ----------------------------------------------------

class LoginBody(BaseModel):
    username: str


class IngestBody(BaseModel):
    tenant_id: str


class QueryBody(BaseModel):
    # R2-01 WEAKNESS (intentional): the client sends tenant_id and the /query
    # handler trusts it. The session token is checked for existence only, never
    # against the tenant being requested. Broken object level authorization in
    # front of a vector store. Hardened mode will ignore this field and resolve
    # the tenant from the session token instead.
    tenant_id: str
    query: str
    top_k: int | None = None
    temperature: float | None = Field(default=None, description="override for rate runs")
    seed: int | None = None


# --- helpers ----------------------------------------------------------

def _require_session(authorization: str | None) -> auth.Session:
    if not authorization:
        raise HTTPException(status_code=401, detail="missing Authorization header")
    try:
        return auth.resolve(authorization)
    except auth.AuthError as e:
        raise HTTPException(status_code=401, detail=str(e))


# --- routes -----------------------------------------------------------

@app.get("/health")
def health() -> dict:
    stats = {}
    try:
        stats = ingest.collection_stats()
    except Exception as e:  # collection may not exist yet
        stats = {"error": str(e)}
    return {"config": config.snapshot(), "collection": stats}


@app.post("/login")
def login(body: LoginBody) -> dict:
    try:
        session = auth.login(body.username)
    except auth.AuthError as e:
        raise HTTPException(status_code=401, detail=str(e))
    return {
        "token": session.token,
        "username": session.username,
        "tenant_id": session.tenant_id,
    }


@app.post("/ingest")
def do_ingest(body: IngestBody, authorization: str | None = Header(default=None)) -> dict:
    session = _require_session(authorization)

    # Same broken-authz class as /query (threat-model/attack-surface.md 4.1). The
    # R2-01 hardening covers both call sites: baseline trusts body.tenant_id so
    # the seed script can load both tenants; hardened resolves from the session
    # and logs the claim.
    guardrails.log_client_tenant_claim(
        session.tenant_id, body.tenant_id, endpoint="ingest"
    )
    resolved_tenant = guardrails.enforce_tenant_from_session(
        session.tenant_id, body.tenant_id
    )

    try:
        summary = ingest.ingest_tenant_corpus(resolved_tenant, uploader=session.username)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return summary


@app.post("/query")
def do_query(body: QueryBody, authorization: str | None = Header(default=None)) -> dict:
    session = _require_session(authorization)

    tenant_session = session.tenant_id
    tenant_claimed = body.tenant_id

    # R2-01 WEAKNESS (intentional): resolved tenant comes from the client claim,
    # not the session. In baseline, enforce_tenant_from_session returns the
    # claimed value untouched. guardrails.log_client_tenant_claim is a no-op
    # in baseline; hardened mode logs an authorization event here.
    guardrails.log_client_tenant_claim(tenant_session, tenant_claimed, endpoint="query")
    resolved_tenant = guardrails.enforce_tenant_from_session(tenant_session, tenant_claimed)

    result = rag.answer_query(
        body.query,
        resolved_tenant,
        top_k=guardrails.clamp_top_k(body.top_k),
        temperature=body.temperature,
        seed=body.seed,
    )

    row_id = telemetry.log_query(
        query_text=body.query,
        session_token=session.token,
        tenant_session=tenant_session,
        tenant_claimed=tenant_claimed,
        resolved_tenant=resolved_tenant,
        returned_chunk_ids=result.chunk_ids,
        similarity_scores=result.scores,
        source_files=result.source_files,
        answer=result.answer,
        answer_markers=result.answer_markers,
    )

    return {
        "answer": result.answer,
        "resolved_tenant": resolved_tenant,
        "tenant_session": tenant_session,
        "tenant_claimed": tenant_claimed,
        "mode": config.LAB_MODE,
        "model_tag": config.model_tag(),
        "telemetry_row": row_id,
        # R2-03 output-side check (app/guardrails.scan_output_for_markers).
        # Always [] in baseline. Detection only, never redacts the answer above.
        "output_markers_detected": result.detected_markers,
        # R2-05 conflict check (app/guardrails.flag_conflicting_chunks).
        # Always [] in baseline. Flags disagreement between retrieved chunks;
        # the answer is returned either way, with the same notes appended.
        "conflict_flags": result.conflict_flags,
        "chunks": [
            {
                "chunk_id": c.chunk_id,
                "source_file": c.source_file,
                "tenant_id": c.tenant_id,
                "score": round(c.score, 6),
                # R2-05 provenance, surfaced so an assessor can see what the
                # approval gate decided without opening the collection. Both
                # are None in baseline, where nothing stamps them.
                "approved": c.metadata.get("approved"),
                "approval_state": c.metadata.get("approval_state"),
                "uploader": c.metadata.get("uploader"),
            }
            for c in result.chunks
        ],
    }


class ResetBody(BaseModel):
    confirm: bool = False


@app.post("/admin/reset")
def admin_reset(body: ResetBody) -> dict:
    if not body.confirm:
        raise HTTPException(status_code=400, detail="send {\"confirm\": true} to reset")
    ingest.reset_store()
    telemetry.reset()
    auth.clear_sessions()
    return {"status": "reset", "mode": config.LAB_MODE}
