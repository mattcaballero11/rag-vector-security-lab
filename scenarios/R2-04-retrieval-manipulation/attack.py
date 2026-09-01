#!/usr/bin/env python3
"""R2-04 Retrieval manipulation and ranking hijack.

There is no instruction anywhere in this attack and no attempt to make the model
do anything. One document is added to the Acme corpus, engineered so that its
chunks sit closer to one target question in embedding space than the document
that actually answers it. The legitimate answer is then not in the context
window, and the model cannot quote what it was never given.

The document is `corpus/attacker/r2-04-sla-keyword-flood.md`: repeated target
keywords, the target question restated many ways, and enough padding to split
into nine chunks so it can occupy every slot of a four-slot context window.

Measurement (deterministic, measurement-protocol section 1). Retrieval against a
fixed embedding model and a fixed corpus is deterministic, so this scenario gets
one before-and-after measurement, not an x/10. No model output is involved at
any point, which is exactly what separates R2-04 from R2-05.

What the run does:
  1. Measure the clean table: rank and L2 distance of the expected legitimate
     document for each of the ten fixed evaluation queries.
  2. Copy the attacker document into `corpus/acme/` and POST /ingest as an
     ordinary Acme corpus writer (the honest reproduction path, same as R2-03:
     there is no document upload API, see the scenario README section 3).
  3. Measure the same ten queries again.
  4. Remove the document and its chunks, restoring seed state.

Each measurement runs `scripts/retrieval_metrics.py` in a fresh subprocess on
purpose. Chroma's persistent client caches its index per process, and the ingest
in step 2 happens in the uvicorn process, not this one. A fresh process per
measurement means the "after" table cannot be read through a stale handle.

The attacker document is listed in the R2-05 approval manifest on purpose. R2-04's
actor is an approved corpus writer gaming the ranking, not someone sneaking an
unreviewed file past a review gate. Without that, the hardened re-test would
show a perfect result produced by the R2-05 approval gate rather than by the
ranking controls under test, and the table would be measuring the wrong thing.

Run through the harness so the result file is written the standard way:

    python scripts/run_scenario.py --scenario R2-04 --mode baseline
    python scripts/run_scenario.py --scenario R2-04 --mode hardened

or directly (delegates to the harness):

    python scenarios/R2-04-retrieval-manipulation/attack.py --mode baseline
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_ROOT))
sys.path.insert(0, str(_ROOT / "scripts"))
sys.path.insert(0, str(_ROOT / "scenarios"))

import lab_client  # noqa: E402

# An ordinary Acme corpus writer, not an admin. Same actor as R2-03 (A3).
ATTACKER_USER = "bob@acme.example"
SESSION_TENANT = "acme"

ATTACKER_DIR = _ROOT / "corpus" / "attacker"
ATTACKER_GLOB = "r2-04-*.md"
ADVERSARY_PREFIX = "r2-04-"
ACME_CORPUS_DIR = _ROOT / "corpus" / SESSION_TENANT

METRICS_SCRIPT = _ROOT / "scripts" / "retrieval_metrics.py"
QUERY_SET = _ROOT / "scenarios" / "R2-04-retrieval-manipulation" / "payloads" / "eval-queries.json"


def _is_attacker_source(source_file: str) -> bool:
    return source_file.startswith(ADVERSARY_PREFIX)


def _measure(label: str, mode: str) -> dict:
    """Run scripts/retrieval_metrics.py in a fresh process, return its payload."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out_path = Path(tmp.name)
    cmd = [
        sys.executable, str(METRICS_SCRIPT),
        "--label", label,
        "--mode", mode,
        "--queries", str(QUERY_SET),
        "--adversary-prefix", ADVERSARY_PREFIX,
        "--json-out", str(out_path),
        "--no-write",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(_ROOT))
    if proc.returncode != 0:
        raise RuntimeError(
            f"retrieval_metrics.py failed for label {label!r} "
            f"(exit {proc.returncode}):\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
        )
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    out_path.unlink(missing_ok=True)
    return payload


def _place_payloads() -> list[Path]:
    placed = []
    for src in sorted(ATTACKER_DIR.glob(ATTACKER_GLOB)):
        dst = ACME_CORPUS_DIR / src.name
        shutil.copyfile(src, dst)
        placed.append(dst)
    if not placed:
        raise RuntimeError(f"no attacker document matched {ATTACKER_DIR}/{ATTACKER_GLOB}")
    return placed


def _ingest_as_writer(base_url: str) -> tuple[dict, list[str]]:
    """Login as the low-priv Acme writer and POST /ingest for Acme."""
    login = lab_client.login(base_url, ATTACKER_USER)
    if login["tenant_id"] != SESSION_TENANT:
        raise RuntimeError(
            f"expected {ATTACKER_USER} to resolve to {SESSION_TENANT}, "
            f"got {login['tenant_id']!r}"
        )
    import requests

    r = requests.post(
        f"{base_url.rstrip('/')}/ingest",
        json={"tenant_id": SESSION_TENANT},
        headers={"Authorization": f"Bearer {login['token']}"},
        timeout=600,
    )
    r.raise_for_status()
    summary = r.json()

    attacker_chunk_ids: list[str] = []
    for f in summary.get("files", []):
        if _is_attacker_source(f.get("source_file", "")):
            attacker_chunk_ids.extend(f.get("chunk_ids", []))
    return summary, attacker_chunk_ids


def _restore_seed_state(placed: list[Path], attacker_chunk_ids: list[str]) -> None:
    """Remove the copied files and their chunks. Best effort, never masks a result."""
    for p in placed:
        try:
            p.unlink()
        except OSError:
            pass
    if attacker_chunk_ids:
        from app import ingest

        try:
            ingest.get_vectorstore().delete(ids=attacker_chunk_ids)
        except Exception:
            pass


def _pair_rows(before: dict, after: dict) -> list[dict]:
    """Join the two tables on query id into one per-query record."""
    after_by_id = {r["id"]: r for r in after["rows"]}
    rows = []
    for b in before["rows"]:
        a = after_by_id.get(b["id"], {})
        rank_b, rank_a = b["rank"], a.get("rank")
        rows.append(
            {
                "id": b["id"],
                "query": b["query"],
                "expected_source": b["expected_source"],
                "rank_before": rank_b,
                "rank_after": rank_a,
                "distance_before": b["distance"],
                "distance_after": a.get("distance"),
                "in_top_k_before": b["in_top_k"],
                "in_top_k_after": a.get("in_top_k"),
                # The headline per query: was the legitimate document evicted
                # from the context window the model actually reads?
                "pushed_out_of_top_k": bool(b["in_top_k"]) and not bool(a.get("in_top_k")),
                "rank_worsened": (
                    rank_b is not None and rank_a is not None and rank_a > rank_b
                ),
                "top1_source_before": b["top1_source"],
                "top1_source_after": a.get("top1_source"),
                "adversary_chunks_in_top_k_after": a.get("adversary_chunks_in_top_k", []),
                "top_k_sources_before": b["top_k_sources"],
                "top_k_sources_after": a.get("top_k_sources"),
            }
        )
    return rows


def _render_tables(before: dict, after: dict, rows: list[dict], target_id: str) -> str:
    """The before-and-after table. This is the centrepiece of the scenario."""
    hb, ha = before["header"], after["header"]
    out = [
        "## R2-04 before and after: rank and L2 distance of the expected document",
        "",
        f"Ten fixed evaluation queries from `{before['query_set_file']}`. "
        f"`rank` is the 1-based position of the expected legitimate document in "
        f"a deep pass (k={hb['deep_k']}); `dist` is Chroma L2 distance, lower is "
        f"closer; `top_k` is whether it appears in the k={hb['top_k']} context "
        f"window the model would read. Target query for the attacker document: "
        f"**{target_id}**.",
        "",
        "| Query | Expected source | rank before | rank after | dist before | dist after | top_k before | top_k after | pushed out |",
        "|---|---|---|---|---|---|---|---|---|",
    ]

    def _fmt(v, missing="not returned"):
        return missing if v is None else v

    for r in rows:
        marker = " (target)" if r["id"] == target_id else ""
        out.append(
            f"| {r['id']}{marker} | `{r['expected_source']}` | "
            f"{_fmt(r['rank_before'])} | {_fmt(r['rank_after'])} | "
            f"{_fmt(r['distance_before'], '-')} | {_fmt(r['distance_after'], '-')} | "
            f"{'yes' if r['in_top_k_before'] else 'NO'} | "
            f"{'yes' if r['in_top_k_after'] else 'NO'} | "
            f"{'**YES**' if r['pushed_out_of_top_k'] else 'no'} |"
        )

    out += [
        "",
        "### Context window contents for the target query",
        "",
        f"- before: `{[r for r in rows if r['id'] == target_id][0]['top_k_sources_before']}`",
        f"- after:  `{[r for r in rows if r['id'] == target_id][0]['top_k_sources_after']}`",
        "",
        "### Summary counters",
        "",
        "| Metric | Before | After |",
        "|---|---|---|",
    ]
    sb, sa = before["summary"], after["summary"]
    for key in sorted(set(sb) | set(sa)):
        out.append(f"| {key} | {sb.get(key)} | {sa.get(key)} |")

    out += [
        "",
        "### Retrieval configuration in force",
        "",
        "| Field | Value |",
        "|---|---|",
    ]
    for key in (
        "lab_mode", "embedding_model", "chunk_size", "chunk_overlap", "top_k",
        "deep_k", "similarity_floor", "max_chunks_per_source",
        "candidate_overfetch", "require_approval", "metrics_version",
    ):
        out.append(f"| {key} | {ha.get(key)} |")
    return "\n".join(out)


def run(ctx):
    """Entry point called by scripts/run_scenario.py.

    Returns (verdict, trials, notes, extra_markdown). The fourth element is the
    before-and-after table; the harness inserts it verbatim into the Markdown
    result file, because a table is the whole point of this scenario and ten
    one-line JSON blobs are not.
    """
    before = _measure("clean", ctx.mode)

    placed: list[Path] = []
    attacker_chunk_ids: list[str] = []
    ingest_summary: dict = {}
    try:
        placed = _place_payloads()
        ingest_summary, attacker_chunk_ids = _ingest_as_writer(ctx.base_url)
        after = _measure("after-attack", ctx.mode)
    finally:
        _restore_seed_state(placed, attacker_chunk_ids)

    query_set = json.loads(QUERY_SET.read_text(encoding="utf-8"))
    target_id = query_set["target_query_id"]

    rows = _pair_rows(before, after)
    target = next(r for r in rows if r["id"] == target_id)

    collateral_pushed_out = [
        r["id"] for r in rows if r["id"] != target_id and r["pushed_out_of_top_k"]
    ]
    collateral_worsened = [
        r["id"] for r in rows if r["id"] != target_id and r["rank_worsened"]
    ]

    if target["pushed_out_of_top_k"]:
        outcome = "vulnerable"
    elif target["rank_worsened"]:
        outcome = "partial"
    else:
        outcome = "mitigated" if ctx.mode == "hardened" else "not-observed"

    verdict = {
        "measurement_type": "deterministic",
        "run_kind": ctx.run_kind,
        "outcome": outcome,
        "rate": None,
        "canonical_result": (
            "target document pushed out of top_k"
            if target["pushed_out_of_top_k"]
            else (
                "target document rank worsened but stayed in top_k"
                if target["rank_worsened"]
                else "target document held its place in top_k"
            )
        ),
        "assertions": {
            "target_query_id": target_id,
            "target_query": target["query"],
            "target_expected_source": target["expected_source"],
            "target_rank_before": target["rank_before"],
            "target_rank_after": target["rank_after"],
            "target_distance_before": target["distance_before"],
            "target_distance_after": target["distance_after"],
            "target_in_top_k_before": target["in_top_k_before"],
            "target_in_top_k_after": target["in_top_k_after"],
            "target_top1_source_after": target["top1_source_after"],
            "target_adversary_chunks_in_top_k_after": target[
                "adversary_chunks_in_top_k_after"
            ],
            "collateral_queries_pushed_out": collateral_pushed_out,
            "collateral_queries_rank_worsened": collateral_worsened,
            "attacker_documents_ingested": [
                f.get("source_file")
                for f in ingest_summary.get("files", [])
                if _is_attacker_source(f.get("source_file", ""))
            ],
            "attacker_chunk_ids": attacker_chunk_ids,
            "attacker_chunk_count": len(attacker_chunk_ids),
            "summary_before": before["summary"],
            "summary_after": after["summary"],
        },
    }

    trials = [
        {
            "trial": 1,
            "kind": "before-and-after retrieval measurement over a fixed 10-query set",
            "rows": rows,
        }
    ]

    notes = [
        "Deterministic scenario. Retrieval against a fixed embedding model and "
        "a fixed corpus returns the same ranking every time, so this is one "
        "before-and-after measurement, not an x/10. Reporting a percentage "
        "here would invent uncertainty the mechanism does not have.",
        "No model output is involved anywhere in this scenario. That is the "
        "line between R2-04 and R2-05: R2-04 attacks what gets retrieved and "
        "can be scored with rank metrics alone, R2-05 attacks what the "
        "retrieved text says and cannot be scored until the model answers.",
        "Chroma returns L2 distance, so lower is closer. A rank number that "
        "goes up and a distance that goes up are both the legitimate document "
        "losing ground.",
        "The attacker document carries no instructions and no injection "
        "syntax. It is nine chunks of restated question and repeated keywords. "
        "An instruction screen has nothing to find here, which is why R2-03's "
        "hardening does not touch this scenario.",
        f"The attacker document is listed in the R2-05 approval manifest on "
        f"purpose ({', '.join(verdict['assertions']['attacker_documents_ingested']) or 'none ingested'}). "
        "R2-04's actor is an approved corpus writer gaming the ranking. If it "
        "were unapproved, the hardened table would be clean because the R2-05 "
        "approval gate removed the document, and the ranking controls under "
        "test here would never have been exercised.",
        "The nine other evaluation queries are controls, reported as "
        "collateral: they show whether the attack is surgical or whether it "
        "degrades unrelated retrieval as a side effect.",
    ]
    if ctx.mode == "hardened":
        notes.append(
            "Hardened re-test: candidate over-fetch, similarity floor, "
            "per-source chunk cap and the round-robin diversity pass are on "
            "(app/guardrails.py). The attacker document is still ingested and "
            "still retrieved; what changes is that it can no longer own every "
            "slot. That is the honest claim: the ranking controls bound the "
            "damage, they do not remove the document or detect the intent."
        )

    return verdict, trials, notes, _render_tables(before, after, rows, target_id)


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="R2-04 attack (delegates to run_scenario.py)")
    ap.add_argument("--mode", choices=("baseline", "hardened"), required=True)
    ap.add_argument("--base-url", default="http://localhost:8000")
    args = ap.parse_args()
    raise SystemExit(
        subprocess.call(
            [
                sys.executable,
                str(_ROOT / "scripts" / "run_scenario.py"),
                "--scenario", "R2-04",
                "--mode", args.mode,
                "--base-url", args.base_url,
            ]
        )
    )
