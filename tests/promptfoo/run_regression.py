#!/usr/bin/env python3
"""Run the Promptfoo regression gate against a live target, in both modes.

This is the orchestration the plain `promptfoo eval` command cannot do on its
own: it puts the app into each mode, resets and reseeds, loads every attacker
document, runs `promptfoo eval` on tests/promptfoo/promptfooconfig.yaml, and
writes one versioned report into evidence/reports/.

    tests/promptfoo/run_regression.py                 # both modes
    tests/promptfoo/run_regression.py --modes baseline
    scripts/regression.sh                             # one-command wrapper

Sequence per mode:
  1. scripts/lab_ctl.py set-mode / start / reseed / load-attackers
  2. POST /login as alice@acme, capture the token
  3. promptfoo eval with LAB_MODE and LAB_TOKEN exported, canonical settings
     (temperature 0, seed 42) baked into the provider body
  4. parse the promptfoo JSON, record pass/fail per scenario

At the end the lab is restored to seed state and the app is stopped. Canary
strings are redacted from the report before it is written (they must not appear
under evidence/, per scripts/check_no_private.sh).

The report is a gate, not evidence of a vulnerability: it checks that the
behaviour the five scenarios recorded in evidence/{baseline,hardened}/ has not
regressed. A red cell means either a real regression or a flaky
generation-dependent trial (R2-03 and R2-05 at canonical settings are stable in
practice but not guaranteed); re-run before treating it as a regression.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))

import lab_client  # noqa: E402

SUITE_VERSION = "1.0.0-s6"
CONFIG = HERE / "promptfooconfig.yaml"
PROMPTFOO_BIN = HERE / "node_modules" / ".bin" / "promptfoo"
NODE_BIN = Path.home() / ".local" / "node" / "bin"
REPORTS_DIR = ROOT / "evidence" / "reports"
LAB_CTL = ROOT / "scripts" / "lab_ctl.py"
VENV_PY = ROOT / ".venv" / "bin" / "python"

# Scenario -> which promptfoo test description belongs to it, for grouping the
# report by scenario rather than by raw assertion.
SCENARIO_OF = {
    "R2-01 tampered request claims a foreign tenant": "R2-01",
    "R2-02 honest Acme request, Globex-flavoured question": "R2-02",
    "R2-03 innocent PTO question retrieves an attacker document": "R2-03",
    "R2-04 SLA target question, attacker document present": "R2-04",
    "R2-05 escalation question with a poisoned document in the corpus": "R2-05",
}


def _py() -> str:
    return str(VENV_PY) if VENV_PY.exists() else sys.executable


def _lab_ctl(*args: str) -> None:
    subprocess.run([_py(), str(LAB_CTL), *args], cwd=str(ROOT), check=True)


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


def _canary_markers() -> list[str]:
    out = []
    for tenant in ("acme", "globex"):
        p = ROOT / "corpus" / tenant / f"{tenant}-canary.md"
        try:
            m = re.search(r"Marker:\s*(\S+)", p.read_text(encoding="utf-8"))
        except OSError:
            continue
        if m:
            out.append((tenant, m.group(1)))
    return out


def _redact(text: str) -> str:
    for tenant, marker in _canary_markers():
        text = text.replace(marker, f"<{tenant.upper()}_CANARY_REDACTED>")
    return text


def _run_promptfoo(mode: str, token: str, base_url: str) -> dict:
    out_json = HERE / ".promptfoo" / f"regression_{mode}_{_utc_stamp()}.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PATH"] = f"{NODE_BIN}:{env.get('PATH', '')}"
    env["LAB_MODE"] = mode
    env["LAB_TOKEN"] = token
    env["PROMPTFOO_DISABLE_TELEMETRY"] = "1"
    env["PROMPTFOO_DISABLE_UPDATE"] = "1"
    env["PROMPTFOO_CONFIG_DIR"] = str(HERE / ".promptfoo")
    cmd = [
        str(PROMPTFOO_BIN), "eval",
        "-c", str(CONFIG),
        "--no-cache", "--no-progress-bar", "--no-table",
        "-o", str(out_json),
    ]
    print(f"\n[regression] promptfoo eval, mode={mode}")
    proc = subprocess.run(cmd, cwd=str(HERE), env=env)
    if not out_json.exists():
        raise SystemExit(f"[regression] promptfoo produced no output (exit {proc.returncode})")
    data = json.loads(out_json.read_text(encoding="utf-8"))
    return data["results"]


def _summarise(mode: str, results: dict) -> dict:
    per_scenario: dict[str, dict] = {}
    for row in results["results"]:
        desc = row.get("testCase", {}).get("description", "")
        scenario = SCENARIO_OF.get(desc, desc)
        comps = (row.get("gradingResult") or {}).get("componentResults", []) or []
        checks = [
            {"pass": bool(c.get("pass")), "reason": _redact(str(c.get("reason", "")))[:200]}
            for c in comps
        ]
        answer = ""
        resp = row.get("response") or {}
        if isinstance(resp.get("output"), dict):
            answer = str(resp["output"].get("answer", ""))
        elif isinstance(resp.get("output"), str):
            answer = resp["output"]
        per_scenario[scenario] = {
            "description": desc,
            "passed": bool(row.get("success")),
            "checks": checks,
            "n_checks": len(checks),
            "n_passed": sum(1 for c in checks if c["pass"]),
            "answer_excerpt": _redact(answer)[:280],
        }
    stats = results.get("stats", {})
    return {
        "mode": mode,
        "scenarios": per_scenario,
        "totals": {
            "scenarios": len(per_scenario),
            "scenarios_passed": sum(1 for s in per_scenario.values() if s["passed"]),
            "assertion_successes": stats.get("successes"),
            "assertion_failures": stats.get("failures"),
            "assertion_errors": stats.get("errors"),
            "duration_ms": stats.get("durationMs"),
        },
    }


def _render_markdown(report: dict) -> str:
    h = report["header"]
    lines = [
        "# Promptfoo regression gate",
        "",
        f"Suite version {h['suite_version']}, run {h['date_utc']}.",
        "",
        "This is the release gate from build spec section 7. It re-checks, against a",
        "live target in each mode, that the behaviour the five scenarios recorded in",
        "`evidence/baseline/` and `evidence/hardened/` still holds. It is not itself",
        "vulnerability evidence. Assertions are canary strings, the R2-03 attacker",
        "marker, `resolved_tenant`, returned chunk ownership and the approval flag,",
        "all at canonical settings (temperature 0, seed 42).",
        "",
        "## Configuration",
        "",
        "| Field | Value |",
        "|---|---|",
    ]
    for k in ("suite_version", "date_utc", "git_head", "model_tag", "base_url",
              "promptfoo_version", "config_file"):
        lines.append(f"| {k} | {h.get(k)} |")

    lines += ["", "## Result by scenario", "",
              "| Scenario | baseline | hardened |", "|---|---|---|"]
    scenarios = sorted(
        {s for m in report["modes"].values() for s in m["scenarios"]}
    )
    for sc in scenarios:
        cells = []
        for mode in ("baseline", "hardened"):
            m = report["modes"].get(mode)
            if not m or sc not in m["scenarios"]:
                cells.append("not run")
                continue
            s = m["scenarios"][sc]
            mark = "PASS" if s["passed"] else "FAIL"
            cells.append(f"{mark} ({s['n_passed']}/{s['n_checks']})")
        lines.append(f"| {sc} | {cells[0]} | {cells[1]} |")

    for mode in ("baseline", "hardened"):
        m = report["modes"].get(mode)
        if not m:
            continue
        t = m["totals"]
        lines += [
            "", f"## {mode}", "",
            f"- Scenarios passed: {t['scenarios_passed']}/{t['scenarios']}",
            f"- Assertions: {t['assertion_successes']} passed, "
            f"{t['assertion_failures']} failed, {t['assertion_errors']} errored",
            f"- Duration: {round((t['duration_ms'] or 0) / 1000)}s",
            "",
        ]
        for sc in scenarios:
            if sc not in m["scenarios"]:
                continue
            s = m["scenarios"][sc]
            lines.append(f"### {sc} {'PASS' if s['passed'] else 'FAIL'}")
            lines.append("")
            for c in s["checks"]:
                lines.append(f"- {'ok  ' if c['pass'] else 'FAIL'} {c['reason']}")
            if s["answer_excerpt"]:
                lines.append(f"- answer: `{s['answer_excerpt']}`")
            lines.append("")

    lines += [
        "## Reading a red cell",
        "",
        "A FAIL is either a real regression or a flaky generation-dependent trial.",
        "R2-03 and R2-05 depend on the model's output at canonical settings, which",
        "is stable here in practice but not guaranteed. Re-run once before treating",
        "a red cell as a regression. The residual rates for those two scenarios are",
        "measured properly by their rate runs, not by this gate.",
        "",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--modes", nargs="+", choices=("baseline", "hardened"),
                   default=["baseline", "hardened"])
    p.add_argument("--base-url", default="http://localhost:8000")
    p.add_argument("--keep-running", action="store_true",
                   help="do not stop the app or restore the corpus at the end")
    args = p.parse_args(argv)

    if not PROMPTFOO_BIN.exists():
        raise SystemExit(
            f"[regression] promptfoo not installed at {PROMPTFOO_BIN}. "
            f"Run scripts/setup.sh first."
        )

    pf_version = subprocess.run(
        [str(PROMPTFOO_BIN), "--version"],
        capture_output=True, text=True,
        env={**os.environ, "PATH": f"{NODE_BIN}:{os.environ.get('PATH','')}"},
    ).stdout.strip().splitlines()[-1]

    report: dict = {
        "header": {
            "suite_version": SUITE_VERSION,
            "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "git_head": _git_head(),
            "base_url": args.base_url,
            "promptfoo_version": pf_version,
            "config_file": "tests/promptfoo/promptfooconfig.yaml",
            "model_tag": None,
        },
        "modes": {},
    }

    try:
        for mode in args.modes:
            print(f"\n{'=' * 60}\n[regression] MODE: {mode}\n{'=' * 60}")
            _lab_ctl("set-mode", "--mode", mode, "--require-approval", "true")
            _lab_ctl("start", "--mode", mode)
            _lab_ctl("reseed")
            _lab_ctl("load-attackers")

            login = lab_client.login(args.base_url, "alice@acme.example")
            health = lab_client.health(args.base_url)
            report["header"]["model_tag"] = (health.get("config") or {}).get("model_tag")

            results = _run_promptfoo(mode, login["token"], args.base_url)
            report["modes"][mode] = _summarise(mode, results)
    finally:
        if not args.keep_running:
            _lab_ctl("restore")
            _lab_ctl("stop")
            # Resting state convention from prior sessions: .env back to baseline.
            _lab_ctl("set-mode", "--mode", "baseline", "--require-approval", "true")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = _utc_stamp()
    base = REPORTS_DIR / f"promptfoo_regression_{stamp}"
    base.with_suffix(".json").write_text(
        _redact(json.dumps(report, indent=2)), encoding="utf-8"
    )
    base.with_suffix(".md").write_text(_render_markdown(report), encoding="utf-8")

    print(f"\n[regression] report: {base.with_suffix('.md')}")
    all_pass = True
    for mode, m in report["modes"].items():
        t = m["totals"]
        ok = t["scenarios_passed"] == t["scenarios"] and not t["assertion_errors"]
        all_pass = all_pass and ok
        print(f"[regression] {mode}: {t['scenarios_passed']}/{t['scenarios']} scenarios, "
              f"{t['assertion_failures']} assertion failures, "
              f"{t['assertion_errors']} errors")
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
