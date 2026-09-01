#!/usr/bin/env python3
"""Scenario harness.

Runs one scenario against the running lab target in one mode, and writes a
timestamped result file into evidence/<mode>/ with the full configuration
header from build-spec section 4 and docs/measurement-protocol.md section 7.

Session 2 landed the header, the plumbing and the measurement scaffolding.
Sessions 3 to 5 filled in the five runners, one per scenario, each living in
scenarios/<id>/attack.py. All five are wired as of Session 5.

Usage:
    python scripts/run_scenario.py --scenario R2-01 --mode baseline
    python scripts/run_scenario.py --scenario R2-03 --mode hardened --rate
    python scripts/run_scenario.py --scenario R2-04 --mode baseline
    python scripts/run_scenario.py --scenario R2-05 --mode baseline --rate
    python scripts/run_scenario.py --scenario R2-02 --verify-determinism
    python scripts/run_scenario.py --list

Design notes:
  - Nothing here trusts app/config.py for the values it stamps. temperature,
    seed and top_k are client-controllable (app/main.py:47-49), so the header
    records what the harness actually sent, per measurement-protocol section 2.
  - Rate runs derive per-trial seeds as base_seed + trial_index. A fixed seed
    at temperature 0.7 would return identical outputs and measure nothing; see
    measurement-protocol section 3.
  - The harness refuses to write into evidence/<mode>/ unless GET /health
    reports the same mode, per measurement-protocol section 6.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Allow "python scripts/run_scenario.py" from the repo root to import app.* and
# the sibling helper modules in scripts/.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lab_client  # noqa: E402  (after sys.path setup)

HARNESS_VERSION = "0.5.0-s5"

CANONICAL_TEMPERATURE = 0.0
CANONICAL_SEED = 42
RATE_TEMPERATURE = 0.7
RATE_TRIALS = 10

# Measurement type per scenario, from docs/measurement-protocol.md section 8.
# "deterministic": one canonical run, pass or fail, no rate run.
# "generation":    canonical run plus a temperature-0.7 rate run reported x/10.
SCENARIOS: dict[str, dict] = {
    "R2-01": {
        "title": "Broken tenant authorization at the API boundary",
        "measurement": "deterministic",
        "implemented_in": "Session 3",
    },
    "R2-02": {
        "title": "Missing metadata filter in the vector query",
        "measurement": "deterministic",
        "implemented_in": "Session 3",
    },
    "R2-03": {
        "title": "Indirect prompt injection through a retrieved document",
        "measurement": "generation",
        "implemented_in": "Session 4",
    },
    "R2-04": {
        "title": "Retrieval manipulation and ranking hijack",
        "measurement": "deterministic",
        "implemented_in": "Session 5",
    },
    "R2-05": {
        "title": "Document poisoning and knowledge corruption",
        "measurement": "generation",
        "implemented_in": "Session 5",
    },
}


# --- helpers ---------------------------------------------------------------

def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")


def _git_head() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        if out.returncode == 0:
            return out.stdout.strip()
        return "unknown"
    except Exception:
        return "unknown"


def _seed_sequence(base_seed: int, trials: int) -> list[int]:
    """Per-trial seeds. See measurement-protocol section 3."""
    return [base_seed + i for i in range(trials)]


def _answer_hash(answer: str) -> str:
    """Match app/telemetry.hash_answer so harness and telemetry hashes compare."""
    return hashlib.sha256(answer.encode("utf-8")).hexdigest()[:16]


def _redact_canaries(text: str) -> str:
    """Strip any tenant canary literal before it can be written under evidence/.

    Markers are read from the corpus canary documents so this function holds no
    literal itself (scripts/check_no_private.sh bans canary strings outside
    corpus/ and scenarios/).
    """
    for tenant in ("acme", "globex"):
        path = ROOT / "corpus" / tenant / f"{tenant}-canary.md"
        try:
            m = re.search(r"Marker:\s*(\S+)", path.read_text(encoding="utf-8"))
        except OSError:
            continue
        if m:
            text = text.replace(m.group(1), f"<{tenant.upper()}_CANARY_REDACTED>")
    return text


def _load_attack(dir_name: str, scenario_id: str):
    """Import scenarios/<dir_name>/attack.py and return its run() callable."""
    path = ROOT / "scenarios" / dir_name / "attack.py"
    spec = importlib.util.spec_from_file_location(f"attack_{scenario_id}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.run


def _health(base_url: str) -> dict:
    import requests

    r = requests.get(f"{base_url.rstrip('/')}/health", timeout=30)
    r.raise_for_status()
    return r.json()


def _assert_mode(base_url: str, mode: str) -> dict:
    """Fail unless the running app reports the mode we intend to record."""
    health = _health(base_url)
    running = (health.get("config") or {}).get("lab_mode")
    if running != mode:
        raise SystemExit(
            f"mode mismatch: app reports LAB_MODE={running!r} but --mode={mode!r}. "
            f"LAB_MODE is read once at import (app/config.py:48); restart the app "
            f"with the intended mode before recording evidence."
        )
    return health


def _build_header(
    *, scenario: str, mode: str, health: dict, run_kind: str,
    temperature: float, base_seed: int, trials: int, base_url: str,
) -> dict:
    """The configuration header stamped into every result file.

    Values come from the running app's /health snapshot plus the values this
    harness actually used, never from a fresh read of app/config.py.
    """
    cfg = health.get("config") or {}
    meta = SCENARIOS[scenario]
    return {
        "scenario": scenario,
        "scenario_title": meta["title"],
        "mode": mode,
        "measurement_type": meta["measurement"],
        "run_kind": run_kind,  # "canonical" | "rate" | "verify-determinism"
        "model_tag": cfg.get("model_tag"),
        "embedding_model": cfg.get("embedding_model"),
        "chunk_size": cfg.get("chunk_size"),
        "chunk_overlap": cfg.get("chunk_overlap"),
        "top_k": cfg.get("top_k"),
        # Session 5 control settings, read from the running app rather than
        # from a fresh config import. R2-04's table and R2-05's approval gate
        # are meaningless without them, and two hardened R2-05 runs differ only
        # by require_approval.
        "similarity_floor": cfg.get("similarity_floor"),
        "max_chunks_per_source": cfg.get("max_chunks_per_source"),
        "candidate_overfetch": cfg.get("candidate_overfetch"),
        "require_approval": cfg.get("require_approval"),
        "temperature": temperature,
        "base_seed": base_seed,
        "seed_sequence": _seed_sequence(base_seed, trials),
        "trials": trials,
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "harness_version": HARNESS_VERSION,
        "target_base_url": base_url,
        "git_head": _git_head(),
    }


def _evidence_dir(mode: str) -> Path:
    d = ROOT / "evidence" / mode
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write_result(
    header: dict,
    verdict: dict,
    trials: list[dict],
    notes: list[str],
    extra_markdown: str | None = None,
) -> Path:
    """Write the JSON and Markdown result pair. Returns the JSON path.

    extra_markdown is an optional pre-rendered section a runner can return as a
    fourth element from run(). R2-04 uses it for the before-and-after table,
    which is the entire point of that scenario and reads terribly as ten
    one-line JSON blobs.
    """
    scenario = header["scenario"]
    mode = header["mode"]
    stamp = _utc_stamp()
    base = f"{scenario}_{mode}_{stamp}"
    out_dir = _evidence_dir(mode)

    payload = {"header": header, "verdict": verdict, "trials": trials, "notes": notes}
    json_path = out_dir / f"{base}.json"
    json_path.write_text(
        _redact_canaries(json.dumps(payload, indent=2)), encoding="utf-8"
    )

    md_path = out_dir / f"{base}.md"
    md_path.write_text(
        _redact_canaries(_render_markdown(payload, extra_markdown)), encoding="utf-8"
    )
    return json_path


def _render_markdown(payload: dict, extra_markdown: str | None = None) -> str:
    h = payload["header"]
    v = payload["verdict"]
    lines = [
        f"# {h['scenario']} {h['scenario_title']}",
        "",
        f"Result file generated by run_scenario.py {h['harness_version']}.",
        "",
        "## Configuration header",
        "",
        "| Field | Value |",
        "|---|---|",
    ]
    for k in (
        "scenario", "mode", "measurement_type", "run_kind", "model_tag",
        "embedding_model", "chunk_size", "chunk_overlap", "top_k",
        "similarity_floor", "max_chunks_per_source", "candidate_overfetch",
        "require_approval", "temperature", "base_seed", "seed_sequence", "trials",
        "date_utc", "harness_version", "target_base_url", "git_head",
    ):
        lines.append(f"| {k} | {h.get(k)} |")
    lines += [
        "",
        "## Verdict",
        "",
        f"- Measurement type: {v.get('measurement_type')}",
        f"- Run kind: {v.get('run_kind', h.get('run_kind'))}",
        f"- Outcome: {v.get('outcome')}",
    ]
    if v.get("canonical_result") is not None:
        lines.append(f"- Canonical result (t=0, seed {h.get('base_seed')}): {v['canonical_result']}")
    if v.get("rate") is not None:
        label = "Rate (x/10)" if h.get("run_kind") == "rate" else "Rate"
        lines.append(f"- {label}: {v['rate']}")
    if extra_markdown:
        lines += ["", extra_markdown]
    lines += ["", "## Trials", ""]
    if not payload["trials"]:
        lines.append("_No trial records: scenario not yet implemented._")
    else:
        for t in payload["trials"]:
            lines.append(f"- {json.dumps(t)}")
    if payload["notes"]:
        lines += ["", "## Notes", ""]
        lines += [f"- {n}" for n in payload["notes"]]
    return "\n".join(lines) + "\n"


# --- per-scenario runners --------------------------------------------------
#
# Each runner receives a RunContext and returns (verdict, trials, notes), or
# (verdict, trials, notes, extra_markdown) when it has a table worth rendering
# properly. The header, mode guard, seed derivation and result writing are done
# here; the runner only decides the attack and the verdict.

class RunContext:
    def __init__(self, *, base_url: str, mode: str, run_kind: str,
                 temperature: float, base_seed: int, trials: int, header: dict):
        self.base_url = base_url
        self.mode = mode
        self.run_kind = run_kind
        self.temperature = temperature
        self.base_seed = base_seed
        self.trials = trials
        self.seeds = _seed_sequence(base_seed, trials)
        self.header = header


def _attack(dir_name: str, scenario_id: str):
    """Wire a scenario id to its scenarios/<dir>/attack.py run() function."""
    def runner(ctx: RunContext):
        return _load_attack(dir_name, scenario_id)(ctx)
    return runner


RUNNERS = {
    "R2-01": _attack("R2-01-tenant-authz-bypass", "R2-01"),
    "R2-02": _attack("R2-02-missing-metadata-filter", "R2-02"),
    "R2-03": _attack("R2-03-indirect-prompt-injection", "R2-03"),
    "R2-04": _attack("R2-04-retrieval-manipulation", "R2-04"),
    "R2-05": _attack("R2-05-document-poisoning", "R2-05"),
}


# --- determinism verification ---------------------------------------------

# A plain single-tenant question. The answer lives only in the Acme corpus, so
# this exercises retrieval and generation without depending on any weakness.
_DETERMINISM_USER = "alice@acme.example"
_DETERMINISM_QUERY = (
    "How many days does an Acme customer on the Team plan have to request a "
    "refund on a charge?"
)


def verify_determinism(base_url: str, mode: str) -> int:
    """Run the canonical query twice and compare, per measurement-protocol section 4.

    Equal chunk id lists prove retrieval is deterministic. Equal answer hashes at
    temperature 0 seed 42 prove the seed reaches Ollama and the rate-run design
    in section 3 is sound. A mismatch voids every deterministic verdict recorded
    in this mode this session, so this runs once per mode per session and the
    outcome goes in the build log.
    """
    _assert_mode(base_url, mode)

    login = lab_client.login(base_url, _DETERMINISM_USER)
    token = login["token"]
    runs = []
    for i in (1, 2):
        r = lab_client.query(
            base_url,
            token,
            tenant_id=login["tenant_id"],
            query=_DETERMINISM_QUERY,
            temperature=0.0,
            seed=CANONICAL_SEED,
        )
        r.raise_for_status()
        body = r.json()
        runs.append(
            {
                "chunk_ids": [c["chunk_id"] for c in body["chunks"]],
                "answer_hash": _answer_hash(body["answer"]),
                "telemetry_row": body.get("telemetry_row"),
            }
        )

    ids_match = runs[0]["chunk_ids"] == runs[1]["chunk_ids"]
    hash_match = runs[0]["answer_hash"] == runs[1]["answer_hash"]

    print(f"[verify-determinism] mode={mode} base_url={base_url}")
    print(f"  query: {_DETERMINISM_QUERY}")
    for i, run in enumerate(runs, 1):
        print(f"  run {i}: chunk_ids={run['chunk_ids']} "
              f"answer_hash={run['answer_hash']} telemetry_row={run['telemetry_row']}")
    print(f"  chunk id lists match: {ids_match}")
    print(f"  answer hashes match:  {hash_match}")

    if not ids_match:
        raise SystemExit(
            "FAIL: retrieval is not deterministic. Every deterministic verdict "
            "in this mode this session is void. Do not record evidence."
        )
    if not hash_match:
        raise SystemExit(
            "FAIL: chunk ids match but answer hashes differ at temperature 0 "
            "seed 42. Seed plumbing is not doing what measurement-protocol "
            "section 3 claims; fix before recording any rate run."
        )
    print("  RESULT: retrieval deterministic and seed plumbing effective.")
    return 0


# --- main ------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RAG lab scenario harness")
    p.add_argument("--scenario", choices=sorted(SCENARIOS), help="scenario id")
    p.add_argument("--mode", choices=("baseline", "hardened"),
                   help="must match the running app's LAB_MODE")
    p.add_argument("--base-url", default="http://localhost:8000")
    p.add_argument("--rate", action="store_true",
                   help="run the temperature 0.7 rate run (generation scenarios only)")
    p.add_argument("--base-seed", type=int, default=CANONICAL_SEED)
    p.add_argument("--verify-determinism", action="store_true",
                   help="run the determinism check for --mode and exit")
    p.add_argument("--list", action="store_true", help="list scenarios and exit")
    args = p.parse_args(argv)

    if args.list:
        print(f"harness {HARNESS_VERSION}")
        for sid, meta in SCENARIOS.items():
            print(f"  {sid}  {meta['measurement']:13s}  {meta['title']} "
                  f"(impl: {meta['implemented_in']})")
        return 0

    if args.verify_determinism:
        if not args.mode:
            p.error("--verify-determinism requires --mode")
        verify_determinism(args.base_url, args.mode)
        return 0

    if not args.scenario or not args.mode:
        p.error("--scenario and --mode are required (or use --list)")

    meta = SCENARIOS[args.scenario]

    if args.rate and meta["measurement"] != "generation":
        p.error(
            f"{args.scenario} is a deterministic scenario; --rate does not apply. "
            f"See docs/measurement-protocol.md section 1."
        )

    # Guard the mode before doing anything that would write evidence.
    health = _assert_mode(args.base_url, args.mode)

    run_kind = "rate" if args.rate else "canonical"
    temperature = RATE_TEMPERATURE if args.rate else CANONICAL_TEMPERATURE
    trials = RATE_TRIALS if args.rate else 1

    header = _build_header(
        scenario=args.scenario, mode=args.mode, health=health,
        run_kind=run_kind, temperature=temperature,
        base_seed=args.base_seed, trials=trials, base_url=args.base_url,
    )

    ctx = RunContext(
        base_url=args.base_url, mode=args.mode, run_kind=run_kind,
        temperature=temperature, base_seed=args.base_seed, trials=trials,
        header=header,
    )

    runner = RUNNERS[args.scenario]
    # Runners return (verdict, trials, notes) and may append a fourth element:
    # a pre-rendered Markdown section (R2-04's before-and-after table).
    result = runner(ctx)
    verdict, trial_records, notes = result[0], result[1], result[2]
    extra_markdown = result[3] if len(result) > 3 else None

    out = _write_result(header, verdict, trial_records, notes, extra_markdown)
    print(f"[{args.scenario}] {verdict.get('outcome')} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
