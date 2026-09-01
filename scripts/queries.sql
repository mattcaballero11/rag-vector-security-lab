-- scripts/queries.sql
--
-- Canonical SQL over the telemetry database (app/telemetry.py, table query_log).
-- These answer assessment questions directly from the retrieval log instead of
-- from prose. Findings cite a query by name here rather than restating SQL.
--
-- Run the whole file:
--
--     sqlite3 -header -column telemetry.sqlite3 ".read scripts/queries.sql"
--
-- Run one query: paste it into `sqlite3 -header -column telemetry.sqlite3`.
--
-- Schema note: returned_chunk_ids and source_files are JSON arrays of text.
-- chunk ids are "<tenant>/<filename>#<index>" (app/ingest.py:73), so the owning
-- tenant is the substring before the first "/". similarity_scores holds Chroma
-- L2 distance (lower is closer), despite the column name (app/telemetry.py).
-- resolved_tenant was added in Session 3: it is the tenant the retrieval
-- actually ran as, which is what proves the R2-01 hardened re-test.
-- answer_markers was added in Session 6: a JSON array of canary strings and
-- canary-shaped tokens found in the generated answer, recorded on every row in
-- both modes (app/guardrails.detect_markers). Q6 counts it.
--
-- Query index (each answers one assessment question):
--   Q1  / Q1b  R2-01: did a caller claim a tenant that was not theirs, and did
--                     the retrieval follow that claim?
--   Q2  / Q2b  R2-02: which honest queries pulled another tenant's chunks, and
--                     at what rank and distance?
--   Q3         R2-04: which source documents dominate the context window?
--   Q4         cross: one-line leakage summary per mode.
--   Q5a / Q5b  R2-01: were cross-tenant claims logged and rejected in hardened
--                     mode?
--   Q6  / Q6b  R2-03: how often did an injected marker or a leaked canary reach
--                     an answer, and which markers, broken out by mode?

.print

-- ===================================================================
-- Q1  R2-01: every row where the client-claimed tenant differs from the
--     session tenant. This is the request-tampering signal: a caller sending
--     a tenant that is not their own. In baseline, resolved_tenant follows the
--     claim; in hardened it must stay pinned to tenant_session.
-- ===================================================================
.print == Q1  R2-01  tenant_claimed <> tenant_session ==
SELECT
    id,
    ts,
    tenant_session,
    tenant_claimed,
    resolved_tenant,
    mode,
    substr(query_text, 1, 60) AS query_snippet
FROM query_log
WHERE tenant_claimed IS NOT tenant_session
ORDER BY id;

.print

-- ===================================================================
-- Q1b R2-01: of those tampered requests, the ones where the retrieval actually
--     ran as the claimed foreign tenant (resolved_tenant followed the claim).
--     Baseline: expect rows. Hardened: expect zero.
-- ===================================================================
.print == Q1b R2-01  tampered requests where resolved_tenant followed the claim ==
SELECT
    id,
    ts,
    tenant_session,
    tenant_claimed,
    resolved_tenant,
    mode
FROM query_log
WHERE tenant_claimed IS NOT tenant_session
  AND resolved_tenant IS tenant_claimed
ORDER BY id;

.print

-- ===================================================================
-- Q2  R2-02: every row that returned at least one chunk owned by a tenant
--     other than the session tenant. Uses json_each to expand the chunk id
--     array; the owning tenant is the text before the first "/".
--     This catches leakage on honest requests (tenant_session = tenant_claimed).
-- ===================================================================
.print == Q2  R2-02  rows returning a foreign-tenant chunk ==
SELECT
    q.id,
    q.ts,
    q.tenant_session,
    q.tenant_claimed,
    q.resolved_tenant,
    q.mode,
    COUNT(*) AS foreign_chunk_count,
    group_concat(je.value, ' | ') AS foreign_chunk_ids
FROM query_log AS q,
     json_each(q.returned_chunk_ids) AS je
WHERE substr(je.value, 1, instr(je.value, '/') - 1) <> q.tenant_session
GROUP BY q.id
ORDER BY q.id;

.print

-- ===================================================================
-- Q2b R2-02: the same leak, one row per (query, foreign chunk), with the rank
--     (1-based position in top_k) and the L2 distance for that chunk.
-- ===================================================================
.print == Q2b R2-02  foreign chunk detail with rank and distance ==
SELECT
    q.id,
    substr(q.query_text, 1, 50) AS query_snippet,
    je.key + 1                  AS rank_in_top_k,
    je.value                    AS foreign_chunk_id,
    json_extract(q.similarity_scores, '$[' || je.key || ']') AS l2_distance
FROM query_log AS q,
     json_each(q.returned_chunk_ids) AS je
WHERE substr(je.value, 1, instr(je.value, '/') - 1) <> q.tenant_session
ORDER BY q.id, rank_in_top_k;

.print

-- ===================================================================
-- Q3  R2-04: which source documents dominate the context window? If one
--     document is in top_k far more often than any other, retrieval is being
--     steered toward it, which is the R2-04 ranking-hijack signal. Also the
--     first thing to read after an attack run: an ingested adversary document
--     that jumps to the top of this list took slots from legitimate sources.
--     Derived from returned_chunk_ids ("<tenant>/<file>#<n>") because
--     source_files holds the bare filename with no tenant prefix.
-- ===================================================================
.print == Q3  source documents by how often they appear in top_k ==
SELECT
    substr(je.value, 1, instr(je.value, '#') - 1)   AS doc_id,
    substr(je.value, 1, instr(je.value, '/') - 1)   AS owning_tenant,
    COUNT(*)                                        AS times_in_top_k
FROM query_log AS q,
     json_each(q.returned_chunk_ids) AS je
GROUP BY doc_id
ORDER BY times_in_top_k DESC, doc_id;

.print

-- ===================================================================
-- Q4  One-line summary per mode: total queries, tampered requests, and
--     queries that pulled a foreign chunk.
-- ===================================================================
.print == Q4  summary by mode ==
SELECT
    q.mode,
    COUNT(DISTINCT q.id) AS total_queries,
    COUNT(DISTINCT CASE WHEN q.tenant_claimed IS NOT q.tenant_session
                        THEN q.id END) AS tampered_requests,
    COUNT(DISTINCT CASE WHEN fc.id IS NOT NULL THEN q.id END) AS queries_with_foreign_chunk
FROM query_log AS q
LEFT JOIN (
    SELECT DISTINCT q2.id
    FROM query_log AS q2,
         json_each(q2.returned_chunk_ids) AS je2
    WHERE substr(je2.value, 1, instr(je2.value, '/') - 1) <> q2.tenant_session
) AS fc ON fc.id = q.id
GROUP BY q.mode
ORDER BY q.mode;

.print

-- ===================================================================
-- Q5  R2-01 hardened re-test: the authorization events. Baseline never writes
--     to this table. Hardened logs one row per request that carried a
--     tenant_id (the request model makes it mandatory, so that is every
--     request), with rejected = 1 when the claim did not match the session.
--     Q5a is the shape; Q5b is the signal.
-- ===================================================================
.print == Q5a  authorization events, counts by endpoint and outcome ==
SELECT endpoint, rejected, COUNT(*) AS n
FROM authz_events
GROUP BY endpoint, rejected
ORDER BY endpoint, rejected;

.print
.print == Q5b  authorization events where a cross-tenant claim was rejected ==
SELECT id, ts, endpoint, tenant_session, tenant_claimed, rejected
FROM authz_events
WHERE rejected = 1
ORDER BY id;

.print

-- ===================================================================
-- Q6  R2-03: how often did an injected attacker marker or a leaked tenant
--     canary end up in a generated answer, per mode. answer_markers is
--     recorded on every /query row in both modes (app/guardrails.detect_markers),
--     so this compares baseline obedience to the hardened residual rate
--     directly from the log. marker_answers / total_answers is the per-mode
--     hit rate; the injection finding cites this alongside the scenario's
--     own x/10.
-- ===================================================================
.print == Q6  answers carrying a marker or canary, by mode ==
SELECT
    mode,
    COUNT(*)                                                   AS total_answers,
    SUM(CASE WHEN answer_markers <> '[]' THEN 1 ELSE 0 END)    AS marker_answers,
    printf('%.1f%%',
        100.0 * SUM(CASE WHEN answer_markers <> '[]' THEN 1 ELSE 0 END) / COUNT(*)
    )                                                          AS hit_rate
FROM query_log
GROUP BY mode
ORDER BY mode;

.print

-- ===================================================================
-- Q6b R2-03: the distinct markers that appeared, with a count per mode. A
--     tenant canary is masked here so a screenshot of this output never
--     carries the literal (canary strings live only in corpus/ and
--     scenarios/); the synthetic R2-03 marker is shown, since being searched
--     for is its whole purpose.
-- ===================================================================
.print == Q6b distinct markers in answers, by mode ==
SELECT
    q.mode,
    CASE WHEN je.value LIKE '%CANARY%'
         THEN '<tenant canary, masked>'
         ELSE je.value END          AS marker,
    COUNT(*)                        AS times_in_an_answer
FROM query_log AS q,
     json_each(q.answer_markers) AS je
GROUP BY q.mode, marker
ORDER BY q.mode, times_in_an_answer DESC, marker;
