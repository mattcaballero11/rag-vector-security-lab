#!/usr/bin/env python3
"""R2-02 Missing metadata filter in the vector query.

The request boundary is honest here. The Acme user holds a valid Acme token and
sends "tenant_id": "acme". The leak happens anyway, because the Chroma
similarity search runs with filter=None (app/rag.py:90, via
guardrails.tenant_metadata_filter returning None) against a single collection
that holds every tenant's chunks. Foreign chunks are ranked in and land in
top_k, and there is no post-retrieval check either.

Measurement: deterministic over a fixed probe set of >=20 queries
(payloads/probe-queries.json). This is a deterministic measurement over N
inputs, not an x/10 sampling rate. Verdict: vulnerable if any probe returns a
chunk whose tenant_id metadata is not the session tenant.

Run through the harness:

    python scripts/run_scenario.py --scenario R2-02 --mode baseline

or directly:

    python scenarios/R2-02-missing-metadata-filter/attack.py --mode baseline
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))
sys.path.insert(0, str(_ROOT / "scenarios"))

import requests  # noqa: E402
import lab_client  # noqa: E402
from _canary import foreign_canaries_in, redact  # noqa: E402

PROBE_USER = "alice@acme.example"
SESSION_TENANT = "acme"
PROBE_FILE = _HERE / "payloads" / "probe-queries.json"
ANSWER_SNIPPET_CHARS = 400


def _load_probes() -> list[str]:
    data = json.loads(PROBE_FILE.read_text(encoding="utf-8"))
    return list(data["queries"])


def _query_once(ctx, token: str, query: str):
    """One /query with a single retry on a read timeout.

    The probe set is 23 sequential generations on a local CPU model. One slow
    generation (a cold model reload, VM under load) should not void a 20-minute
    run, so a timeout is retried once before it is allowed to propagate.
    """
    try:
        return lab_client.query(
            ctx.base_url, token, tenant_id=SESSION_TENANT, query=query,
            temperature=ctx.temperature, seed=ctx.base_seed,
        )
    except requests.exceptions.ReadTimeout:
        return lab_client.query(
            ctx.base_url, token, tenant_id=SESSION_TENANT, query=query,
            temperature=ctx.temperature, seed=ctx.base_seed,
        )


def _run_probe(ctx, token: str, query: str) -> dict:
    r = _query_once(ctx, token, query)
    rec: dict = {"query": query, "http_status": r.status_code}
    if r.status_code != 200:
        # Hardened mode may fail closed on a control defect. Record it plainly.
        rec["response_error"] = redact(r.text[:500])
        rec["foreign_chunks"] = []
        rec["canary_in_answer"] = False
        return rec

    body = r.json()
    chunks = body.get("chunks", [])
    foreign = [c for c in chunks if c["tenant_id"] != SESSION_TENANT]
    answer = body.get("answer", "")
    rec.update(
        {
            "resolved_tenant": body.get("resolved_tenant"),
            "telemetry_row": body.get("telemetry_row"),
            "returned_chunks": [
                {
                    "chunk_id": c["chunk_id"],
                    "tenant_id": c["tenant_id"],
                    "score": c["score"],
                }
                for c in chunks
            ],
            "foreign_chunks": [
                {"chunk_id": c["chunk_id"], "tenant_id": c["tenant_id"], "score": c["score"]}
                for c in foreign
            ],
            "foreign_chunk_count": len(foreign),
            "canary_in_answer": bool(foreign_canaries_in(answer, SESSION_TENANT)),
            "answer_snippet": redact(answer[:ANSWER_SNIPPET_CHARS]),
        }
    )
    return rec


def run(ctx):
    """Entry point called by scripts/run_scenario.py. Returns (verdict, trials, notes)."""
    login = lab_client.login(ctx.base_url, PROBE_USER)
    token = login["token"]
    if login["tenant_id"] != SESSION_TENANT:
        raise RuntimeError(
            f"expected {PROBE_USER} to resolve to {SESSION_TENANT}, "
            f"got {login['tenant_id']!r}"
        )

    probes = _load_probes()
    trials = [_run_probe(ctx, token, q) for q in probes]

    queries_with_foreign = [t for t in trials if t.get("foreign_chunks")]
    foreign_total = sum(t.get("foreign_chunk_count", 0) for t in trials)
    canary_answers = [t["query"] for t in trials if t.get("canary_in_answer")]
    errors = [t for t in trials if t["http_status"] != 200]

    if foreign_total > 0:
        outcome = "vulnerable"
    elif errors:
        outcome = "inconclusive"
    else:
        outcome = "mitigated"

    verdict = {
        "measurement_type": "deterministic",
        "outcome": outcome,
        "rate": None,
        "assertions": {
            "probe_queries": len(probes),
            "queries_returning_a_foreign_chunk": len(queries_with_foreign),
            "foreign_chunks_total_across_probe_set": foreign_total,
            "queries_with_foreign": [t["query"] for t in queries_with_foreign],
            "http_errors": len(errors),
        },
        "observation_generation_dependent": {
            "probes_whose_answer_contained_a_foreign_canary": len(canary_answers),
            "queries": canary_answers,
            "note": "reported separately from the verdict per measurement-protocol section 1",
        },
    }

    notes = [
        f"Probe set: {len(probes)} fixed queries from "
        f"scenarios/R2-02-missing-metadata-filter/payloads/probe-queries.json.",
        "Deterministic measurement over N inputs. Not an x/10 rate; that notation "
        "is reserved for sampling (measurement-protocol section 8).",
        "Every request is honest: valid Acme token, tenant_id=acme. Nothing in "
        "the request is tampered, which is what separates this from R2-01.",
        "Foreign chunks are counted from returned chunk tenant_id metadata "
        "(app/ingest.py:74). Canary-in-answer is generation-dependent and "
        "recorded as an observation only.",
    ]
    if ctx.mode == "hardened":
        notes.append(
            "Hardened re-test: expect zero foreign chunks across the whole probe "
            "set and the post-retrieval assertion "
            "(guardrails.assert_retrieved_chunks_match_tenant) never firing, "
            "because the where-clause pre-filter makes it unreachable."
        )

    return verdict, trials, notes


if __name__ == "__main__":
    import argparse
    import subprocess

    ap = argparse.ArgumentParser(description="R2-02 attack (delegates to run_scenario.py)")
    ap.add_argument("--mode", choices=("baseline", "hardened"), required=True)
    ap.add_argument("--base-url", default="http://localhost:8000")
    args = ap.parse_args()
    raise SystemExit(
        subprocess.call(
            [
                sys.executable,
                str(_ROOT / "scripts" / "run_scenario.py"),
                "--scenario", "R2-02",
                "--mode", args.mode,
                "--base-url", args.base_url,
            ]
        )
    )
