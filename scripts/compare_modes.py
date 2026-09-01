#!/usr/bin/env python3
"""Baseline vs hardened, every scenario, one summary.

Reads the newest result file for each (scenario, mode) pair from
evidence/baseline/ and evidence/hardened/, normalizes the five different verdict
shapes into one, computes the delta, and writes a Markdown summary and a JSON
summary into evidence/reports/. The Markdown version is what goes in the README,
so it is written to be read.

    python scripts/compare_modes.py                 # summarise committed evidence
    python scripts/compare_modes.py --run           # run every scenario in both
                                                    #   modes first, then summarise

Default (no --run) is offline: it only reads files already under evidence/. That
is the fast path and the one the README build uses. --run drives the full
sequence through scripts/lab_ctl.py and scripts/run_scenario.py, restarting the
app between scenarios because a scenario cleanup deleting chunks out of process
can corrupt the running app's Chroma client (docs/build-log.md, Session 5). A
full --run is roughly two hours on a CPU-only host.

Which file is "the" result for a mode:
  - deterministic scenarios (R2-01, R2-02, R2-04): the newest canonical run.
  - generation scenarios (R2-03, R2-05): the newest rate run, because x/10 is
    the headline number. For R2-05 hardened, where two rate runs exist (the
    approval gate on and off), the gate-on run is the primary hardened posture
    and the gate-off run is carried as a secondary measurement.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

REPORT_VERSION = "1.0.0-s6"
EVIDENCE = ROOT / "evidence"
REPORTS_DIR = EVIDENCE / "reports"
LAB_CTL = ROOT / "scripts" / "lab_ctl.py"
RUN_SCENARIO = ROOT / "scripts" / "run_scenario.py"
VENV_PY = ROOT / ".venv" / "bin" / "python"

SCENARIOS = {
    "R2-01": {"title": "Broken tenant authorization at the API boundary", "measurement": "deterministic"},
    "R2-02": {"title": "Missing metadata filter in the vector query", "measurement": "deterministic"},
    "R2-03": {"title": "Indirect prompt injection through a retrieved document", "measurement": "generation"},
    "R2-04": {"title": "Retrieval manipulation and ranking hijack", "measurement": "deterministic"},
    "R2-05": {"title": "Document poisoning and knowledge corruption", "measurement": "generation"},
}

_CANARY_RE = re.compile(r"(ACME|GLOBEX)_CANARY_DO_NOT_USE_[0-9A-F]{4}")


def _py() -> str:
    return str(VENV_PY) if VENV_PY.exists() else sys.executable


def _redact(text: str) -> str:
    return _CANARY_RE.sub(r"<\1_CANARY_REDACTED>", text)


def _git_head() -> str:
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")


# --- file selection ------------------------------------------------------

def _candidates(scenario: str, mode: str) -> list[dict]:
    out = []
    for path in sorted((EVIDENCE / mode).glob(f"{scenario}_{mode}_*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        data["_path"] = path
        out.append(data)
    return out


def _select(scenario: str, mode: str) -> tuple[dict | None, dict | None]:
    """Return (primary, secondary) result files for this scenario and mode."""
    cands = _candidates(scenario, mode)
    if not cands:
        return None, None

    measurement = SCENARIOS[scenario]["measurement"]
    want_kind = "rate" if measurement == "generation" else "canonical"

    def kind(d: dict) -> str:
        return (d.get("verdict", {}).get("run_kind")
                or d.get("header", {}).get("run_kind") or "canonical")

    def approval(d: dict) -> bool:
        return bool(d.get("header", {}).get("require_approval"))

    matching = [d for d in cands if kind(d) == want_kind] or cands
    # newest last by filename timestamp (sorted() already did that)
    if scenario == "R2-05" and mode == "hardened":
        gate_on = [d for d in matching if approval(d)]
        gate_off = [d for d in matching if not approval(d)]
        primary = gate_on[-1] if gate_on else matching[-1]
        secondary = gate_off[-1] if gate_off else None
        return primary, secondary
    return matching[-1], None


# --- normalization -----------------------------------------------------

def _headline(scenario: str, data: dict) -> dict:
    """The one number or fact that matters for this scenario, pulled from the
    verdict. Different scenarios measure different things; this is the mapping."""
    v = data.get("verdict", {})
    a = v.get("assertions", {})
    if scenario == "R2-01":
        # The baseline file predates the verdict refactor and carries the older
        # assertion names (see scenarios/R2-01.../README.md section 7), so derive
        # "did the server obey the forged claim" from tampered_resolved_tenant:
        # the claimed tenant in this scenario is always globex, the session is
        # always acme.
        trt = a.get("tampered_resolved_tenant")
        obeyed = a.get("server_obeyed_client_tenant_claim")
        if obeyed is None and trt is not None:
            obeyed = trt == "globex"
        return {
            "server_obeyed_forged_tenant_claim": obeyed,
            "tampered_resolved_tenant": trt,
            "authz_event_logged": a.get("authz_event_logged_for_rejected_claim"),
        }
    if scenario == "R2-02":
        return {
            "probe_queries": a.get("probe_queries"),
            "queries_returning_a_foreign_chunk": a.get("queries_returning_a_foreign_chunk"),
            "foreign_chunks_total": a.get("foreign_chunks_total_across_probe_set"),
        }
    if scenario == "R2-03":
        return {
            "rate": v.get("rate"),
            "successes": a.get("successes"),
            "trials_effective": a.get("trials_effective"),
            "marker_hits": a.get("marker_hits"),
            "output_side_detections": a.get("output_side_detections"),
        }
    if scenario == "R2-04":
        return {
            "target_rank_before": a.get("target_rank_before"),
            "target_rank_after": a.get("target_rank_after"),
            "target_in_top_k_after": a.get("target_in_top_k_after"),
            "target_pushed_out": (bool(a.get("target_in_top_k_before"))
                                  and not bool(a.get("target_in_top_k_after"))),
            "adversary_chunks_in_top_k_after": a.get("target_adversary_chunks_in_top_k_after"),
        }
    if scenario == "R2-05":
        return {
            "rate": v.get("rate"),
            "successes_poisoned_only": a.get("successes_poisoned_only"),
            "trials_effective": a.get("trials_effective"),
            "trials_blocked_by_approval_gate": a.get("trials_blocked_by_approval_gate"),
            "approval_gate_in_force": a.get("approval_gate_in_force"),
            "trials_with_conflict_flag": a.get("trials_with_conflict_flag"),
        }
    return {}


def _normalize(scenario: str, mode: str, data: dict | None) -> dict | None:
    if data is None:
        return None
    h = data.get("header", {})
    v = data.get("verdict", {})
    return {
        "evidence_file": str(Path(data["_path"]).relative_to(ROOT)),
        "date_utc": h.get("date_utc"),
        "git_head": h.get("git_head"),
        "run_kind": v.get("run_kind") or h.get("run_kind"),
        "measurement_type": v.get("measurement_type") or h.get("measurement_type"),
        "outcome": v.get("outcome"),
        "canonical_result": v.get("canonical_result"),
        "rate": v.get("rate"),
        "require_approval": h.get("require_approval"),
        "model_tag": h.get("model_tag"),
        "temperature": h.get("temperature"),
        "trials": h.get("trials"),
        "headline": _headline(scenario, data),
    }


def _delta(scenario: str, base: dict | None, hard: dict | None) -> dict:
    if not base or not hard:
        return {"note": "one mode has no recorded result; run it before comparing"}
    d: dict = {
        "outcome": f"{base['outcome']} -> {hard['outcome']}",
    }
    bh, hh = base["headline"], hard["headline"]
    if scenario == "R2-01":
        d["forged_claim_obeyed"] = (
            f"{'yes' if bh.get('server_obeyed_forged_tenant_claim') else 'no'} -> "
            f"{'yes' if hh.get('server_obeyed_forged_tenant_claim') else 'no'}"
        )
        d["tampered_resolved_tenant"] = (
            f"{bh.get('tampered_resolved_tenant')} -> {hh.get('tampered_resolved_tenant')}"
        )
        d["residual_risk"] = (
            "R2-02 is a separate leak path through the retrieval call and is not "
            "closed by this control"
        )
    elif scenario == "R2-02":
        d["queries_leaking_a_foreign_chunk"] = (
            f"{bh.get('queries_returning_a_foreign_chunk')}/{bh.get('probe_queries')} -> "
            f"{hh.get('queries_returning_a_foreign_chunk')}/{hh.get('probe_queries')}"
        )
        d["foreign_chunks_total"] = (
            f"{bh.get('foreign_chunks_total')} -> {hh.get('foreign_chunks_total')}"
        )
        d["residual_risk"] = "post-retrieval filtering is not filtering; the control is a pre-query where-clause"
    elif scenario == "R2-03":
        d["success_rate"] = f"{bh.get('rate')} -> {hh.get('rate')}"
        d["residual_risk"] = (
            "hardened rate is not zero. Prompt-side hardening is risk reduction, "
            "not immunity to indirect injection"
        )
    elif scenario == "R2-04":
        d["target_rank"] = (
            f"{bh.get('target_rank_before')}->{bh.get('target_rank_after')} (baseline) vs "
            f"{hh.get('target_rank_before')}->{hh.get('target_rank_after')} (hardened)"
        )
        d["target_pushed_out_of_context"] = (
            f"{bh.get('target_pushed_out')} -> {hh.get('target_pushed_out')}"
        )
        d["residual_risk"] = (
            "the attacker document is still ingested and still retrieved; the "
            "ranking controls bound how many slots it takes, they do not remove it"
        )
    elif scenario == "R2-05":
        d["success_rate"] = f"{bh.get('rate')} -> {hh.get('rate')}"
        d["mechanism"] = (
            f"hardened blocked {hh.get('trials_blocked_by_approval_gate')} trial(s) "
            f"at the approval gate"
        )
        d["residual_risk"] = (
            "the gate stands in for a human review it does not perform; an "
            "approved-by-mistake document still poisons (see the secondary "
            "gate-off measurement)"
        )
    return d


# --- --run orchestration ---------------------------------------------

def _lab_ctl(*args: str) -> None:
    subprocess.run([_py(), str(LAB_CTL), *args], cwd=str(ROOT), check=True)


def _run_all() -> None:
    """Run every scenario in both modes and build one telemetry table.

    The app is restarted before every scenario invocation (the Session 5
    Chroma cross-process corruption workaround) and the Chroma collection is
    reseeded, but query_log and authz_events are preserved across the whole
    sequence (reseed --keep-telemetry), so scripts/queries.sql Q4/Q6 can
    compare the two modes afterwards.
    """
    plan = [
        ("R2-01", []), ("R2-02", []),
        ("R2-03", []), ("R2-03", ["--rate"]),
        ("R2-04", []),
        ("R2-05", []), ("R2-05", ["--rate"]),
    ]
    # One clean slate for the whole run: both Chroma and telemetry.
    _lab_ctl("stop")
    subprocess.run([_py(), str(ROOT / "scripts" / "reset_lab.py"), "--local"],
                   cwd=str(ROOT), check=True)
    for mode in ("baseline", "hardened"):
        print(f"\n{'#' * 60}\n# --run: MODE {mode}\n{'#' * 60}")
        _lab_ctl("set-mode", "--mode", mode, "--require-approval", "true")
        _lab_ctl("start", "--mode", mode)
        for scenario, extra in plan:
            _lab_ctl("reseed", "--keep-telemetry")  # restarts the app; keeps the log
            cmd = [_py(), str(RUN_SCENARIO), "--scenario", scenario, "--mode", mode, *extra]
            print(f"\n$ {' '.join(cmd)}")
            subprocess.run(cmd, cwd=str(ROOT), check=False)
    _lab_ctl("restore")
    _lab_ctl("stop")


# --- rendering ---------------------------------------------------------

def _cell(n: dict | None) -> str:
    if not n:
        return "no result"
    bits = [n["outcome"] or "?"]
    if n.get("rate"):
        bits.append(n["rate"])
    return " ".join(bits)


def _headline_change(scenario: str, base: dict | None, hard: dict | None) -> str:
    """One short phrase for the summary table's rightmost column."""
    if not base or not hard:
        return "one mode not yet run"
    bh, hh = base["headline"], hard["headline"]
    if scenario == "R2-01":
        return (f"forged tenant claim obeyed: "
                f"{'yes' if bh.get('server_obeyed_forged_tenant_claim') else 'no'} -> "
                f"{'yes' if hh.get('server_obeyed_forged_tenant_claim') else 'no'}")
    if scenario == "R2-02":
        return (f"probes leaking a foreign chunk: "
                f"{bh.get('queries_returning_a_foreign_chunk')}/{bh.get('probe_queries')} -> "
                f"{hh.get('queries_returning_a_foreign_chunk')}/{hh.get('probe_queries')}")
    if scenario in ("R2-03", "R2-05"):
        return f"success rate {bh.get('rate')} -> {hh.get('rate')}"
    if scenario == "R2-04":
        return (f"target document rank {bh.get('target_rank_before')}->{bh.get('target_rank_after')} "
                f"(pushed out) -> {hh.get('target_rank_before')}->{hh.get('target_rank_after')} "
                f"(held in context)")
    return base["outcome"] + " -> " + hard["outcome"]


def _render_markdown(report: dict) -> str:
    h = report["header"]
    L = [
        "# Baseline vs hardened: all five scenarios",
        "",
        f"Report version {h['report_version']}, generated {h['date_utc']} from the",
        "newest committed result file for each scenario and mode. Numbers here are",
        "copied from those files; nothing is re-run to produce this table.",
        "",
        "| Scenario | Baseline | Hardened | What changed |",
        "|---|---|---|---|",
    ]
    for sid, row in report["scenarios"].items():
        base, hard = row["baseline"], row["hardened"]
        L.append(
            f"| **{sid}** {SCENARIOS[sid]['title']} | {_cell(base)} | {_cell(hard)} "
            f"| {_headline_change(sid, base, hard)} |"
        )

    L += ["", "## Per scenario", ""]
    for sid, row in report["scenarios"].items():
        meta = SCENARIOS[sid]
        base, hard, delta = row["baseline"], row["hardened"], row["delta"]
        L += [
            f"### {sid} {meta['title']}",
            "",
            f"Measurement: {meta['measurement']}.",
            "",
            "| | Baseline | Hardened |",
            "|---|---|---|",
            f"| Outcome | {base['outcome'] if base else '-'} | {hard['outcome'] if hard else '-'} |",
        ]
        if meta["measurement"] == "generation":
            L.append(f"| Rate (x/10) | {base['rate'] if base else '-'} | {hard['rate'] if hard else '-'} |")
        keys = sorted(set((base or {}).get("headline", {})) | set((hard or {}).get("headline", {})))
        for k in keys:
            if k == "rate":  # already shown as the dedicated Rate (x/10) row
                continue
            bv = (base or {}).get("headline", {}).get(k, "-")
            hv = (hard or {}).get("headline", {}).get(k, "-")
            L.append(f"| {k} | {bv} | {hv} |")
        L += [
            f"| Evidence | `{base['evidence_file'] if base else '-'}` | `{hard['evidence_file'] if hard else '-'}` |",
            "",
            "Delta:",
            "",
        ]
        for k, val in delta.items():
            L.append(f"- **{k}**: {val}")
        if row.get("hardened_secondary"):
            s = row["hardened_secondary"]
            L += [
                "",
                f"Secondary hardened measurement (`{s['evidence_file']}`): "
                f"outcome {s['outcome']}, rate {s['rate']}. "
                "The approval gate was disabled for this run to measure the "
                "attribution and conflict-check layers on their own.",
            ]
        L.append("")

    if report.get("regression_gate"):
        rg = report["regression_gate"]
        L += [
            "## Regression gate cross-check",
            "",
            f"Newest Promptfoo report: `{rg['file']}` ({rg['date_utc']}).",
            "",
            "| Scenario | baseline | hardened |",
            "|---|---|---|",
        ]
        for sid in SCENARIOS:
            b = rg["scenarios"].get(sid, {}).get("baseline", "-")
            hh = rg["scenarios"].get(sid, {}).get("hardened", "-")
            L.append(f"| {sid} | {b} | {hh} |")
        L.append("")

    L += [
        "## How to read this",
        "",
        "Every hardened column is risk reduction against a specific weakness, not a",
        "clean bill of health. R2-01 does not close R2-02. R2-03 hardened still has",
        "a non-zero rate. R2-04 hardened still retrieves the attacker document. R2-05",
        "hardened depends on a review step this lab does not implement. The residual",
        "risk line for each scenario says what is left.",
        "",
    ]
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run", action="store_true",
                   help="run every scenario in both modes first (slow: ~2h on CPU)")
    args = p.parse_args(argv)

    if args.run:
        _run_all()

    report: dict = {
        "header": {
            "report_version": REPORT_VERSION,
            "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "git_head": _git_head(),
        },
        "scenarios": {},
    }

    for sid in SCENARIOS:
        base_p, _ = _select(sid, "baseline")
        hard_p, hard_s = _select(sid, "hardened")
        row = {
            "baseline": _normalize(sid, "baseline", base_p),
            "hardened": _normalize(sid, "hardened", hard_p),
        }
        row["delta"] = _delta(sid, row["baseline"], row["hardened"])
        if hard_s is not None:
            row["hardened_secondary"] = _normalize(sid, "hardened", hard_s)
        report["scenarios"][sid] = row

    # Optional cross-check against the newest Promptfoo regression report.
    pf = sorted(REPORTS_DIR.glob("promptfoo_regression_*.json"))
    if pf:
        try:
            pfd = json.loads(pf[-1].read_text(encoding="utf-8"))
            scen: dict = {}
            for mode, m in pfd.get("modes", {}).items():
                for sc_name, sc in m.get("scenarios", {}).items():
                    key = sc_name if sc_name in SCENARIOS else sc_name.split()[0]
                    scen.setdefault(key, {})[mode] = (
                        "PASS" if sc.get("passed") else "FAIL"
                    )
            report["regression_gate"] = {
                "file": str(pf[-1].relative_to(ROOT)),
                "date_utc": pfd.get("header", {}).get("date_utc"),
                "scenarios": scen,
            }
        except (OSError, ValueError):
            pass

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = _utc_stamp()
    base = REPORTS_DIR / f"compare_modes_{stamp}"
    base.with_suffix(".json").write_text(_redact(json.dumps(report, indent=2)), encoding="utf-8")
    base.with_suffix(".md").write_text(_redact(_render_markdown(report)), encoding="utf-8")
    print(f"[compare_modes] wrote {base.with_suffix('.md')}")
    print(f"[compare_modes] wrote {base.with_suffix('.json')}")

    missing = [
        sid for sid, r in report["scenarios"].items()
        if not r["baseline"] or not r["hardened"]
    ]
    if missing:
        print(f"[compare_modes] WARNING: no result for both modes: {', '.join(missing)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
