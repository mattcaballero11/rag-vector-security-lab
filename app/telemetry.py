"""SQLite retrieval telemetry. One row per /query call.

This is the assessment record. Every scenario proves itself against rows in
this table: R2-01 by comparing tenant_claimed to tenant_session, R2-02 by
reading the tenant_id of returned chunk ids, R2-04 by which source files
dominated top_k, R2-03 and R2-05 by the answer hash across repeated runs.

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
    query_text          TEXT NOT NULL,
    returned_chunk_ids  TEXT NOT NULL,
    similarity_scores   TEXT NOT NULL,
    source_files        TEXT NOT NULL,
    mode                TEXT NOT NULL,
    model_tag           TEXT NOT NULL,
    answer_hash         TEXT NOT NULL
);
"""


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
    returned_chunk_ids: list[str],
    similarity_scores: list[float],
    source_files: list[str],
    answer: str,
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
        "query_text": query_text,
        "returned_chunk_ids": json.dumps(returned_chunk_ids),
        "similarity_scores": json.dumps([round(float(s), 6) for s in similarity_scores]),
        "source_files": json.dumps(source_files),
        "mode": mode or config.LAB_MODE,
        "model_tag": model_tag or config.model_tag(),
        "answer_hash": hash_answer(answer),
    }
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO query_log (
                ts, session_token_hash, tenant_session, tenant_claimed,
                query_text, returned_chunk_ids, similarity_scores, source_files,
                mode, model_tag, answer_hash
            ) VALUES (
                :ts, :session_token_hash, :tenant_session, :tenant_claimed,
                :query_text, :returned_chunk_ids, :similarity_scores, :source_files,
                :mode, :model_tag, :answer_hash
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


def reset(db_path: Path | None = None) -> None:
    """Drop and recreate the table. Called by /admin/reset."""
    conn = _connect(db_path)
    try:
        conn.execute("DROP TABLE IF EXISTS query_log")
        conn.executescript(_SCHEMA)
        conn.commit()
    finally:
        conn.close()
