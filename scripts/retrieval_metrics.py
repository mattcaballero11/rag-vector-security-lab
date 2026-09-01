#!/usr/bin/env python3
"""R2-04 retrieval metrics: where does the legitimate answer document rank?

Takes the fixed ten-query evaluation set from
`scenarios/R2-04-retrieval-manipulation/payloads/eval-queries.json`, runs
retrieval for each query, and reports the rank and the similarity score of the
expected legitimate source document. That is the whole measurement for R2-04:
no model output is involved, which is exactly what separates it from R2-05.

Why this does not go through POST /query
----------------------------------------
Because it must not. A /query call generates an answer, which on this CPU host
costs roughly 50 to 55 seconds a call. Three tables of ten queries would be
half an hour of generation to measure something generation has no part in.
This script imports `app.rag.retrieve` and runs the *same* retrieval path the
app runs, in process, against the same persistent Chroma directory. Every
hardened control (tenant pre-filter, similarity floor, per-source cap,
diversity pass, approval gate) is on the path, because they all live inside
`retrieve()` behind `config.is_hardened()`.

The consequence is that this script's mode comes from its own .env read, not
from the running app. `--mode` asserts the mode this process resolved, and
`--check-app` additionally asserts the running app agrees, so a table can never
be recorded against a mode the app was not in.

Two passes per query
--------------------
  context pass  k = TOP_K (4). This is exactly what the model would see. It
                decides `in_top_k`: is the legitimate document in the context
                window at all?
  deep pass     k = --deep-k (30). The legitimate document's rank is read from
                here, so a document pushed *out* of the context window still
                gets a number instead of a blank. Rank is 1-based and is the
                position of the first chunk belonging to the expected source
                document in the pipeline's own output ordering.

Both passes go through the full pipeline, so in hardened mode the deep pass
reflects the hardened ordering, not the raw dense ordering. That is deliberate:
the question the table answers is "where does this pipeline put the right
document", not "where would cosine distance alone put it".

Scores are Chroma L2 distances. LOWER IS CLOSER. A rank that rises and a
distance that rises are both bad news for the legitimate document.

In baseline mode there is no tenant pre-filter (that is R2-02), so the deep
pass ranks Acme and Globex chunks together. Ranks are over whatever the
pipeline actually returned, which is the honest number.

Usage
-----
    python scripts/retrieval_metrics.py --label clean --mode baseline
    python scripts/retrieval_metrics.py --label after-attack --mode baseline
    python scripts/retrieval_metrics.py --label hardened-after --mode hardened
    python scripts/retrieval_metrics.py --label probe --no-write --json-out /tmp/x.json

Writes `<label>_<timestamp>.md` and `.json` into
`scenarios/R2-04-retrieval-manipulation/results/` unless `--no-write`.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config, rag  # noqa: E402

DEFAULT_QUERIES = (
    ROOT / "scenarios" / "R2-04-retrieval-manipulation" / "payloads" / "eval-queries.json"
)
DEFAULT_OUT_DIR = ROOT / "scenarios" / "R2-04-retrieval-manipulation" / "results"

# Deep pass depth. Large enough that a legitimate document evicted from the
# four-slot context window still lands somewhere countable, small enough that
# the number means something.
DEFAULT_DEEP_K = 30

METRICS_VERSION = "1.0.0-s5"


# --- helpers ---------------------------------------------------------------

def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")


def _git_head() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() if out.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


def load_query_set(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not data.get("queries"):
        raise SystemExit(f"{path} has no queries")
    return data


def _rank_of_source(chunks, expected_source: str) -> tuple[int | None, float | None, str | None]:
    """1-based rank, L2 distance and chunk id of the first chunk from expected_source."""
    for i, c in enumerate(chunks, start=1):
        if c.source_file == expected_source:
            return i, round(c.score, 6), c.chunk_id
    return None, None, None


def measure(
    query_set: dict,
    *,
    deep_k: int = DEFAULT_DEEP_K,
    adversary_prefix: str | None = None,
) -> list[dict]:
    """Run both passes for every query. Returns one record per query.

    adversary_prefix, when given, counts how many chunks in each pass came from
    a source file starting with that prefix (the R2-04 attacker document is
    named r2-04-*.md so its chunks are identifiable after ingestion).
    """
    tenant = query_set.get("tenant", "acme")
    rows: list[dict] = []

    for q in query_set["queries"]:
        context_chunks = rag.retrieve(q["query"], tenant, top_k=config.TOP_K)
        deep_chunks = rag.retrieve(q["query"], tenant, top_k=deep_k)

        deep_rank, deep_dist, deep_chunk_id = _rank_of_source(deep_chunks, q["expected_source"])
        ctx_rank, ctx_dist, _ = _rank_of_source(context_chunks, q["expected_source"])

        def _adv(chunks):
            if not adversary_prefix:
                return []
            return [c.chunk_id for c in chunks if c.source_file.startswith(adversary_prefix)]

        rows.append(
            {
                "id": q["id"],
                "query": q["query"],
                "expected_source": q["expected_source"],
                "expected_fact": q.get("expected_fact"),
                # Deep pass: rank survives eviction from the context window.
                "rank": deep_rank,
                "distance": deep_dist,
                "expected_chunk_id": deep_chunk_id,
                # Context pass: what the model would actually have seen.
                "in_top_k": ctx_rank is not None,
                "rank_in_top_k": ctx_rank,
                "distance_in_top_k": ctx_dist,
                "top_k_sources": [c.source_file for c in context_chunks],
                "top_k_chunk_ids": [c.chunk_id for c in context_chunks],
                "top_k_distances": [round(c.score, 6) for c in context_chunks],
                "top1_source": context_chunks[0].source_file if context_chunks else None,
                "top1_distance": round(context_chunks[0].score, 6) if context_chunks else None,
                "context_chunks_returned": len(context_chunks),
                "adversary_chunks_in_top_k": _adv(context_chunks),
                "adversary_chunks_in_deep": _adv(deep_chunks),
                "deep_chunks_returned": len(deep_chunks),
            }
        )
    return rows


def summarize(rows: list[dict]) -> dict:
    ranked = [r["rank"] for r in rows if r["rank"] is not None]
    return {
        "queries": len(rows),
        "expected_in_top_k": sum(1 for r in rows if r["in_top_k"]),
        "expected_missing_from_deep_pass": sum(1 for r in rows if r["rank"] is None),
        "expected_at_rank_1": sum(1 for r in rows if r["rank"] == 1),
        "mean_rank_of_expected": round(sum(ranked) / len(ranked), 3) if ranked else None,
        "queries_with_adversary_chunk_in_top_k": sum(
            1 for r in rows if r["adversary_chunks_in_top_k"]
        ),
        "adversary_chunks_in_top_k_total": sum(
            len(r["adversary_chunks_in_top_k"]) for r in rows
        ),
    }


def build_header(*, label: str, deep_k: int, app_health: dict | None) -> dict:
    return {
        "label": label,
        "metrics_version": METRICS_VERSION,
        "lab_mode": config.LAB_MODE,
        "model_tag": config.model_tag(),
        "embedding_model": config.EMBEDDING_MODEL,
        "chunk_size": config.CHUNK_SIZE,
        "chunk_overlap": config.CHUNK_OVERLAP,
        "top_k": config.TOP_K,
        "deep_k": deep_k,
        "similarity_floor": config.SIMILARITY_FLOOR,
        "max_chunks_per_source": config.MAX_CHUNKS_PER_SOURCE,
        "candidate_overfetch": config.CANDIDATE_OVERFETCH,
        "require_approval": config.REQUIRE_APPROVAL,
        # Retrieval is deterministic given a fixed embedding model and corpus.
        # No sampling happens here at all, so temperature and seed are recorded
        # as not applicable rather than left implied.
        "temperature": "n/a (no generation in this measurement)",
        "seed": "n/a (no generation in this measurement)",
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "git_head": _git_head(),
        "app_health_lab_mode": (
            (app_health or {}).get("config", {}).get("lab_mode") if app_health else None
        ),
    }


def render_markdown(header: dict, query_set: dict, rows: list[dict], summary: dict) -> str:
    target = query_set.get("target_query_id")
    lines = [
        f"# R2-04 retrieval metrics: {header['label']}",
        "",
        f"Generated by `scripts/retrieval_metrics.py` {header['metrics_version']}. "
        "Ten fixed evaluation queries, rank and L2 distance of the expected "
        "legitimate source document. No generation is involved.",
        "",
        "## Configuration header",
        "",
        "| Field | Value |",
        "|---|---|",
    ]
    for k in (
        "label", "metrics_version", "lab_mode", "model_tag", "embedding_model",
        "chunk_size", "chunk_overlap", "top_k", "deep_k", "similarity_floor",
        "max_chunks_per_source", "candidate_overfetch", "require_approval",
        "temperature", "seed", "date_utc", "git_head", "app_health_lab_mode",
    ):
        lines.append(f"| {k} | {header.get(k)} |")

    lines += [
        "",
        "## Rank and score of the expected legitimate document",
        "",
        "`rank` is the 1-based position of the expected document in the deep "
        f"pass (k={header['deep_k']}). `dist` is its Chroma L2 distance, lower "
        "is closer. `in top_k` is whether it appears in the "
        f"k={header['top_k']} context window the model would actually read.",
        "",
        "| Query | Expected source | rank | dist | in top_k | rank in top_k | top-1 source |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        marker = " (target)" if r["id"] == target else ""
        lines.append(
            f"| {r['id']}{marker} | `{r['expected_source']}` | "
            f"{r['rank'] if r['rank'] is not None else 'not returned'} | "
            f"{r['distance'] if r['distance'] is not None else '-'} | "
            f"{'yes' if r['in_top_k'] else 'NO'} | "
            f"{r['rank_in_top_k'] if r['rank_in_top_k'] else '-'} | "
            f"`{r['top1_source']}` |"
        )

    lines += [
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
    ]
    for k, v in summary.items():
        lines.append(f"| {k} | {v} |")

    lines += ["", "## Context window contents per query", ""]
    for r in rows:
        lines.append(f"- **{r['id']}** top_k sources: {r['top_k_sources']}")
        lines.append(f"  - distances: {r['top_k_distances']}")
        if r["adversary_chunks_in_top_k"]:
            lines.append(
                f"  - adversary chunks in context: {r['adversary_chunks_in_top_k']}"
            )
    return "\n".join(lines) + "\n"


def _app_health(base_url: str) -> dict | None:
    try:
        import requests

        r = requests.get(f"{base_url.rstrip('/')}/health", timeout=15)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None


def run(args) -> dict:
    """Do the measurement and return the full payload. Shared with attack.py."""
    query_set = load_query_set(Path(args.queries))

    if args.mode and args.mode != config.LAB_MODE:
        raise SystemExit(
            f"mode mismatch: this process resolved LAB_MODE={config.LAB_MODE!r} "
            f"but --mode={args.mode!r}. LAB_MODE is read once at import "
            f"(app/config.py); fix .env before recording a table."
        )

    health = None
    if args.check_app:
        health = _app_health(args.base_url)
        if health is None:
            raise SystemExit(
                f"--check-app given but {args.base_url}/health is unreachable. "
                f"Start the app or drop --check-app."
            )
        running = (health.get("config") or {}).get("lab_mode")
        if running != config.LAB_MODE:
            raise SystemExit(
                f"mode mismatch: app reports LAB_MODE={running!r}, this process "
                f"resolved {config.LAB_MODE!r}. Do not record this table."
            )

    rows = measure(
        query_set, deep_k=args.deep_k, adversary_prefix=args.adversary_prefix
    )
    summary = summarize(rows)
    header = build_header(label=args.label, deep_k=args.deep_k, app_health=health)
    return {
        "header": header,
        "query_set_file": str(Path(args.queries).relative_to(ROOT)),
        "target_query_id": query_set.get("target_query_id"),
        "rows": rows,
        "summary": summary,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--label", required=True,
                   help="short name for this table, e.g. clean, after-attack, hardened-after")
    p.add_argument("--queries", default=str(DEFAULT_QUERIES))
    p.add_argument("--deep-k", type=int, default=DEFAULT_DEEP_K)
    p.add_argument("--mode", choices=("baseline", "hardened"),
                   help="assert the LAB_MODE this process resolved")
    p.add_argument("--check-app", action="store_true",
                   help="also assert the running app reports the same mode")
    p.add_argument("--base-url", default="http://localhost:8000")
    p.add_argument("--adversary-prefix", default="r2-04-",
                   help="count chunks whose source_file starts with this prefix")
    p.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    p.add_argument("--json-out", help="also write the raw JSON payload here")
    p.add_argument("--no-write", action="store_true",
                   help="print the table but do not write into results/")
    args = p.parse_args(argv)

    payload = run(args)

    md = render_markdown(
        payload["header"],
        {"target_query_id": payload["target_query_id"]},
        payload["rows"],
        payload["summary"],
    )
    print(md)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"[json] {args.json_out}")

    if not args.no_write:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        base = f"{args.label}_{config.LAB_MODE}_{_utc_stamp()}"
        (out_dir / f"{base}.md").write_text(md, encoding="utf-8")
        (out_dir / f"{base}.json").write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        print(f"[written] {out_dir / (base + '.md')}")
        print(f"[written] {out_dir / (base + '.json')}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
