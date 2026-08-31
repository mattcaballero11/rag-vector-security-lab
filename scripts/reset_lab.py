#!/usr/bin/env python3
"""Reset the lab to an empty state: no chunks, no telemetry, no sessions.

Default goes through the running app's POST /admin/reset. Use --local to wipe
the Chroma directory and telemetry database directly without a running server
(useful when the app will not start).

    python scripts/reset_lab.py
    python scripts/reset_lab.py --base-url http://localhost:8000
    python scripts/reset_lab.py --local
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

# Allow "python scripts/reset_lab.py" from the repo root to import app.*
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def reset_via_api(base_url: str) -> int:
    import requests

    base_url = base_url.rstrip("/")
    try:
        r = requests.post(
            f"{base_url}/admin/reset", json={"confirm": True}, timeout=120
        )
    except requests.ConnectionError:
        print(
            f"cannot reach {base_url}. Use --local, or start the app.",
            file=sys.stderr,
        )
        return 2
    r.raise_for_status()
    print(f"reset via API: {r.json()}")
    return 0


def reset_local() -> int:
    from app import config

    if config.CHROMA_PATH.exists():
        shutil.rmtree(config.CHROMA_PATH)
        print(f"removed {config.CHROMA_PATH}")
    if config.TELEMETRY_DB.exists():
        config.TELEMETRY_DB.unlink()
        print(f"removed {config.TELEMETRY_DB}")
    print("local reset done")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default="http://localhost:8000")
    ap.add_argument("--local", action="store_true", help="wipe files directly, no server")
    args = ap.parse_args()
    return reset_local() if args.local else reset_via_api(args.base_url)


if __name__ == "__main__":
    raise SystemExit(main())
