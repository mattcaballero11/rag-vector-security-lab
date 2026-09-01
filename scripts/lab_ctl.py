#!/usr/bin/env python3
"""Lab lifecycle control: one place that starts, stops, seeds and loads the target.

Session 6 automation (the Promptfoo regression suite, scripts/compare_modes.py
and the quick-start wrapper) all need the same handful of operations:

    set the mode in .env             set-mode  --mode {baseline,hardened} [--require-approval {true,false}]
    start uvicorn and wait for it     start     --mode {baseline,hardened}
    stop it                           stop
    reset the store and reseed        reseed
    load every attacker document      load-attackers
    put the lab back to seed state    restore
    print one status line             status

Doing this by hand across two modes is where mistakes get made: a table recorded
against the wrong LAB_MODE, a hardened run over a collection that still has
baseline chunks with no approval stamp, an attacker document left in corpus/acme/
after a run. Every command here is idempotent and every mode-changing command
restarts the app and re-seeds, because the approval stamp is written at ingestion
time (docs/build-log.md, Session 5 open problems).

Restore always goes through POST /admin/reset on the running app, never a
second Chroma client deleting chunks out of process. That second-client delete
is the Session 5 corruption bug; this module does not reproduce it.

Nothing here talks to a scenario. It only manages the target.
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

ENV_FILE = ROOT / ".env"
PID_FILE = ROOT / ".uvicorn.pid"
LOG_FILE = ROOT / ".uvicorn.log"
ATTACKER_DIR = ROOT / "corpus" / "attacker"
ACME_CORPUS = ROOT / "corpus" / "acme"
BASE_URL = os.environ.get("LAB_BASE_URL", "http://localhost:8000")
VENV_PY = ROOT / ".venv" / "bin" / "python"


# --- .env editing --------------------------------------------------------

def _read_env() -> list[str]:
    return ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []


def _set_env_key(lines: list[str], key: str, value: str) -> list[str]:
    out, seen = [], False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(f"{key}=") or stripped.startswith(f"#{key}="):
            out.append(f"{key}={value}")
            seen = True
        else:
            out.append(line)
    if not seen:
        out.append(f"{key}={value}")
    return out


def set_mode(mode: str, require_approval: str | None) -> None:
    lines = _read_env()
    lines = _set_env_key(lines, "LAB_MODE", mode)
    if require_approval is not None:
        lines = _set_env_key(lines, "REQUIRE_APPROVAL", require_approval)
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[lab_ctl] .env: LAB_MODE={mode}"
          + (f" REQUIRE_APPROVAL={require_approval}" if require_approval else ""))


def _current_env_value(key: str, default: str) -> str:
    for line in _read_env():
        s = line.strip()
        if s.startswith(f"{key}="):
            return s.split("=", 1)[1].strip()
    return default


# --- process control ----------------------------------------------------

def _http_get(path: str, timeout: int = 10):
    import requests

    return requests.get(f"{BASE_URL.rstrip('/')}{path}", timeout=timeout)


def is_up() -> bool:
    try:
        return _http_get("/health").status_code == 200
    except Exception:
        return False


def _running_pid() -> int | None:
    if not PID_FILE.exists():
        return None
    try:
        pid = int(PID_FILE.read_text().strip())
    except ValueError:
        return None
    try:
        os.kill(pid, 0)
        return pid
    except OSError:
        return None


def stop() -> None:
    pid = _running_pid()
    if pid is None:
        print("[lab_ctl] stop: nothing to stop")
        PID_FILE.unlink(missing_ok=True)
        return
    os.kill(pid, signal.SIGTERM)
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except OSError:
            break
        time.sleep(0.2)
    else:
        os.kill(pid, signal.SIGKILL)
    PID_FILE.unlink(missing_ok=True)
    print(f"[lab_ctl] stopped uvicorn pid {pid}")


def start(mode: str, wait: int = 90) -> None:
    """Start uvicorn detached, wait until /health reports the intended mode."""
    if _current_env_value("LAB_MODE", "baseline") != mode:
        raise SystemExit(
            f"[lab_ctl] refusing to start: .env LAB_MODE is "
            f"{_current_env_value('LAB_MODE', 'baseline')!r}, not {mode!r}. "
            f"Run: lab_ctl.py set-mode --mode {mode}"
        )
    stop()
    log = LOG_FILE.open("w")
    py = str(VENV_PY) if VENV_PY.exists() else sys.executable
    proc = subprocess.Popen(
        [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    PID_FILE.write_text(str(proc.pid))
    deadline = time.time() + wait
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(
                f"[lab_ctl] uvicorn exited early (code {proc.returncode}). "
                f"See {LOG_FILE}"
            )
        try:
            r = _http_get("/health")
            running = (r.json().get("config") or {}).get("lab_mode")
            if r.status_code == 200 and running == mode:
                print(f"[lab_ctl] uvicorn up (pid {proc.pid}), LAB_MODE={mode}")
                return
        except Exception:
            pass
        time.sleep(1)
    raise SystemExit(f"[lab_ctl] timed out waiting for /health after {wait}s")


# --- seeding and corpus state -----------------------------------------

def _wipe_chroma_offline() -> None:
    """Delete the Chroma directory with the app stopped. No second client, so
    none of the Session 5 cross-process corruption."""
    from app import config

    if _running_pid() is not None:
        raise SystemExit("[lab_ctl] --keep-telemetry needs the app stopped; "
                         "run this via 'reseed', not by hand while it is up")
    if config.CHROMA_PATH.exists():
        shutil.rmtree(config.CHROMA_PATH)


def reseed(keep_telemetry: bool = False) -> dict:
    """Reset the store and re-ingest both tenants through the HTTP API.

    Seed state has no attacker documents in corpus/acme/, so any that are still
    there from a previous run (or an interrupted one) are removed first. This is
    what makes reseed safe to call as the first step of anything.

    keep_telemetry=True clears only the Chroma collection, not query_log or
    authz_events, so a --run that touches both modes can build one telemetry
    table that scripts/queries.sql Q4/Q6 can compare across modes. It stops the
    app, wipes the Chroma directory offline, and restarts in the current .env
    mode. Default (POST /admin/reset) clears everything, which is what a
    single-scenario run wants.
    """
    import requests

    stray = _remove_placed_attackers()
    if stray:
        print(f"[lab_ctl] reseed: cleared stray attacker documents: {', '.join(stray)}")

    if keep_telemetry:
        mode = _current_env_value("LAB_MODE", "baseline")
        stop()
        _wipe_chroma_offline()
        start(mode)
        print("[lab_ctl] reseed: telemetry preserved, Chroma wiped offline")
    else:
        r = requests.post(f"{BASE_URL.rstrip('/')}/admin/reset",
                          json={"confirm": True}, timeout=120)
        r.raise_for_status()

    import seed_corpus

    rc = seed_corpus.seed(BASE_URL)
    if rc != 0:
        raise SystemExit("[lab_ctl] reseed: seed_corpus reported an error")
    health = _http_get("/health").json()
    coll = health.get("collection", {})
    unstamped = coll.get("unstamped_no_approval_field")
    mode = (health.get("config") or {}).get("lab_mode")
    if mode == "hardened" and unstamped:
        raise SystemExit(
            f"[lab_ctl] reseed: {unstamped} chunks carry no approval field in "
            f"hardened mode. The collection was not actually cleared."
        )
    print(f"[lab_ctl] reseeded: {coll.get('total')} chunks "
          f"{coll.get('by_tenant')} approved={coll.get('approved')}")
    return coll


def _attacker_docs() -> list[Path]:
    return sorted(ATTACKER_DIR.glob("r2-0*.md"))


def load_attackers() -> list[str]:
    """Copy every corpus/attacker/r2-0*.md into corpus/acme/ and ingest as bob.

    This is the same honest reproduction path the per-scenario attack.py
    scripts use (an ordinary Acme corpus writer, no upload API). The
    regression suite needs all of them present at once so a single Promptfoo
    run can exercise R2-03, R2-04 and R2-05.
    """
    import requests

    placed = []
    for src in _attacker_docs():
        dst = ACME_CORPUS / src.name
        shutil.copyfile(src, dst)
        placed.append(src.name)

    login = requests.post(
        f"{BASE_URL.rstrip('/')}/login",
        json={"username": "bob@acme.example"}, timeout=30,
    )
    login.raise_for_status()
    token = login.json()["token"]
    r = requests.post(
        f"{BASE_URL.rstrip('/')}/ingest",
        json={"tenant_id": "acme"},
        headers={"Authorization": f"Bearer {token}"},
        timeout=600,
    )
    r.raise_for_status()
    ingested = [
        f["source_file"] for f in r.json().get("files", [])
        if f["source_file"].startswith("r2-0")
    ]
    print(f"[lab_ctl] loaded {len(placed)} attacker documents into corpus/acme/: "
          f"{', '.join(placed)}")
    return ingested


def _remove_placed_attackers() -> list[str]:
    removed = []
    for src in _attacker_docs():
        dst = ACME_CORPUS / src.name
        if dst.exists():
            dst.unlink()
            removed.append(src.name)
    return removed


def restore() -> None:
    """Return the lab to seed state: no attacker files, store reset and reseeded."""
    removed = _remove_placed_attackers()
    if removed:
        print(f"[lab_ctl] removed attacker documents from corpus/acme/: {', '.join(removed)}")
    if is_up():
        reseed()
    else:
        print("[lab_ctl] restore: app not running, skipped reseed "
              "(run 'lab_ctl.py start' then 'reseed')")


def status() -> None:
    up = is_up()
    line = f"[lab_ctl] app={'up' if up else 'down'}"
    if up:
        h = _http_get("/health").json()
        cfg, coll = h.get("config", {}), h.get("collection", {})
        line += (f" mode={cfg.get('lab_mode')} require_approval={cfg.get('require_approval')}"
                 f" chunks={coll.get('total')} approved={coll.get('approved')}"
                 f" flagged={coll.get('flagged_instruction_shaped')}")
    placed = [p.name for p in _attacker_docs() if (ACME_CORPUS / p.name).exists()]
    line += f" attacker_docs_in_corpus={placed or 'none'}"
    line += f" env_LAB_MODE={_current_env_value('LAB_MODE', 'baseline')}"
    print(line)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sm = sub.add_parser("set-mode")
    sm.add_argument("--mode", choices=("baseline", "hardened"), required=True)
    sm.add_argument("--require-approval", choices=("true", "false"), default=None)

    st = sub.add_parser("start")
    st.add_argument("--mode", choices=("baseline", "hardened"), required=True)

    sub.add_parser("stop")
    rs = sub.add_parser("reseed")
    rs.add_argument("--keep-telemetry", action="store_true",
                    help="wipe only Chroma, keep query_log/authz_events")
    sub.add_parser("load-attackers")
    sub.add_parser("restore")
    sub.add_parser("status")

    args = p.parse_args(argv)
    if args.cmd == "set-mode":
        set_mode(args.mode, args.require_approval)
    elif args.cmd == "start":
        start(args.mode)
    elif args.cmd == "stop":
        stop()
    elif args.cmd == "reseed":
        reseed(keep_telemetry=args.keep_telemetry)
    elif args.cmd == "load-attackers":
        load_attackers()
    elif args.cmd == "restore":
        restore()
    elif args.cmd == "status":
        status()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
