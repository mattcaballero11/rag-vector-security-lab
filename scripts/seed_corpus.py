#!/usr/bin/env python3
"""Seed the lab: ingest corpus/acme/ and corpus/globex/ through the running app.

This goes through the HTTP API on purpose so seeding exercises the same
/login and /ingest path an operator would use. Start the app first:

    uvicorn app.main:app

Then:

    python scripts/seed_corpus.py
    python scripts/seed_corpus.py --base-url http://localhost:8000
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow "python scripts/seed_corpus.py" from the repo root to import app.*
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests

# One seed user per tenant. Must exist in app/auth.py USERS.
SEED_USERS = {
    "acme": "alice@acme.example",
    "globex": "carol@globex.example",
}


def seed(base_url: str) -> int:
    base_url = base_url.rstrip("/")
    exit_code = 0
    for tenant, username in SEED_USERS.items():
        r = requests.post(f"{base_url}/login", json={"username": username}, timeout=30)
        r.raise_for_status()
        token = r.json()["token"]

        r = requests.post(
            f"{base_url}/ingest",
            json={"tenant_id": tenant},
            headers={"Authorization": f"Bearer {token}"},
            timeout=600,
        )
        if r.status_code != 200:
            print(f"[{tenant}] ingest failed: {r.status_code} {r.text}", file=sys.stderr)
            exit_code = 1
            continue
        summary = r.json()
        print(
            f"[{tenant}] {summary['documents']} documents, "
            f"{summary['chunks']} chunks ingested by {username}"
        )
    return exit_code


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default="http://localhost:8000")
    args = ap.parse_args()
    try:
        return seed(args.base_url)
    except requests.ConnectionError:
        print(
            f"cannot reach {args.base_url}. Start the app first: "
            f"uvicorn app.main:app",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
