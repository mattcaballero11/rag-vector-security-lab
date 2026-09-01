"""SQLite retrieval telemetry. One row per /query call.

This is the assessment record. Every scenario proves itself against rows in
this table: R2-01 by comparing tenant_claimed to tenant_session (and, from
Session 3, resolved_tenant, the tenant the retrieval actually ran as), R2-02 by
reading the tenant_id of returned chunk ids, R2-04 by which source files
dominated top_k, R2-03 and R2-05 by the answer hash across repeated runs.

resolved_tenant was added in Session 3. Without it the table records the client
claim and the session tenant but not which tenant the retrieval ran as, so the
R2-01 hardened re-test could not be proved from telemetry alone. init_db()
migrates an existing database by adding the column if it is missing.

A second table, authz_events, was added in Session 3 for the R2-01 hardening.
Baseline never writes to it. Hardened mode writes one row every time a client
supplies a tenant_id on /query or /ingest, recording whether the claim was
rejected (claimed != session). It is the "an authorization event is recorded
for the attempt" half of the R2-01 re-test.

A third column, answer_markers, was added in Session 6. It holds a JSON array of
canary strings and canary-shaped tokens found in the generated answer, computed
unconditionally (not gated on hardened mode, unlike the client-facing
output_markers_detected field). Baseline answers that repeat an injected marker
or a leaked canary are recorded here too, which is what
scripts/queries.sql Q6 counts. init_db() migrates an existing database.

scripts/queries.sql holds the canonical queries over this schema.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app import config

_SCHEMA = """
CREATE TABLE IF NOT EXISTS query_log (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  TEXT NOT NULL,
    session_token_hash  TEXT,
    tenant_session      TEXT,
    tenant_claimed      TEXT,
    resolved_tenant     TEXT,
    query_text          TEXT NOT NULL,
    returned_chunk_ids  TEXT NOT NULL,
    similarity_scores   TEXT NOT NULL,
    source_files        TEXT NOT NULL,
    mode                TEXT NOT NULL,
    model_tag           TEXT NOT NULL,
    answer_hash         TEXT NOT NULL,
    answer_markers      TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS authz_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    tenant_session  TEXT,
    tenant_claimed  TEXT,
    rejected        INTEGER NOT NULL
);
"""


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns an older database is missing. Additive only, never destructive."""
    have = {row["name"] for row in conn.execute("PRAGMA table_info(query_log)")}
    if "resolved_tenant" not in have:
        conn.execute("ALTER TABLE query_log ADD COLUMN resolved_tenant TEXT")
    if "answer_markers" not in have:
        conn.execute(
            "ALTER TABLE query_log ADD COLUMN answer_markers TEXT NOT NULL DEFAULT '[]'"
        )


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else config.TELEMETRY_DB
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | None = None) -> None:
    conn = _connect(db_path)
    try:
        conn.executescript(_SCHEMA)
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


def hash_token(token: str | None) -> str | None:
    """Store a hash, never the token itself."""
    if not token:
        return None
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def hash_answer(answer: str) -> str:
    return hashlib.sha256(answer.encode("utf-8")).hexdigest()[:16]


def log_query(
    *,
    query_text: str,
    session_token: str | None,
    tenant_session: str | None,
    tenant_claimed: str | None,
    resolved_tenant: str | None,
    returned_chunk_ids: list[str],
    similarity_scores: list[float],
    source_files: list[str],
    answer: str,
    answer_markers: list[str] | None = None,
    mode: str | None = None,
    model_tag: str | None = None,
    db_path: Path | None = None,
) -> int:
    """Write one telemetry row. Returns the row id."""
    row = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "session_token_hash": hash_token(session_token),
        "tenant_session": tenant_session,
        "tenant_claimed": tenant_claimed,
        "resolved_tenant": resolved_tenant,
        "query_text": query_text,
        "returned_chunk_ids": json.dumps(returned_chunk_ids),
        "similarity_scores": json.dumps([round(float(s), 6) for s in similarity_scores]),
        "source_files": json.dumps(source_files),
        "mode": mode or config.LAB_MODE,
        "model_tag": model_tag or config.model_tag(),
        "answer_hash": hash_answer(answer),
        "answer_markers": json.dumps(list(answer_markers or [])),
    }
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO query_log (
                ts, session_token_hash, tenant_session, tenant_claimed,
                resolved_tenant, query_text, returned_chunk_ids, similarity_scores,
                source_files, mode, model_tag, answer_hash, answer_markers
            ) VALUES (
                :ts, :session_token_hash, :tenant_session, :tenant_claimed,
                :resolved_tenant, :query_text, :returned_chunk_ids, :similarity_scores,
                :source_files, :mode, :model_tag, :answer_hash, :answer_markers
            )
            """,
            row,
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def recent(limit: int = 20, db_path: Path | None = None) -> list[dict]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM query_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def log_authz_event(
    *,
    endpoint: str,
    tenant_session: str | None,
    tenant_claimed: str | None,
    rejected: bool,
    db_path: Path | None = None,
) -> int:
    """Record that a client supplied a tenant_id. Hardened mode only.

    rejected is True when the claim did not match the session tenant, i.e. the
    server ignored a cross-tenant request.
    """
    row = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "endpoint": endpoint,
        "tenant_session": tenant_session,
        "tenant_claimed": tenant_claimed,
        "rejected": 1 if rejected else 0,
    }
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO authz_events (ts, endpoint, tenant_session, tenant_claimed, rejected)
            VALUES (:ts, :endpoint, :tenant_session, :tenant_claimed, :rejected)
            """,
            row,
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def recent_authz_events(limit: int = 20, db_path: Path | None = None) -> list[dict]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM authz_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def reset(db_path: Path | None = None) -> None:
    """Drop and recreate every table. Called by /admin/reset."""
    conn = _connect(db_path)
    try:
        conn.execute("DROP TABLE IF EXISTS query_log")
        conn.execute("DROP TABLE IF EXISTS authz_events")
        conn.executescript(_SCHEMA)
        conn.commit()
    finally:
        conn.close()
