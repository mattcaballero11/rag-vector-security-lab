#!/usr/bin/env python3
"""Generate the R2-05 approval manifest: which documents may be retrieved.

The R2-05 weakness is that writing a file into the corpus is the entire attack.
The hardening is a review gate: hardened ingestion stamps `approved=True` on a
chunk only when its document appears in this manifest AND the content hash of
the text being ingested matches the hash recorded here. Anything else is
ingested but not retrievable.

Two properties fall out of keying on the hash rather than on the filename:

  - A new file nobody reviewed is not in the manifest, so it is unapproved.
  - An approved file edited in place no longer hashes to its approved
    revision, so it revokes its own approval. That is the in-place variant of
    the poisoning attack, and a filename allowlist would miss it entirely.

This script stands in for the human review step. It does not review anything:
it records that a revision was approved, the way a signed-off manifest would.
Say that plainly in the finding rather than implying the gate validates content.

Usage:
    python scripts/approve_corpus.py
    python scripts/approve_corpus.py --approver alice@acme.example
    python scripts/approve_corpus.py --also corpus/attacker/r2-04-sla-keyword-flood.md=acme
    python scripts/approve_corpus.py --check

`--also PATH=TENANT` approves a document that does not live in corpus/<tenant>/
yet, recorded under the doc_id it will have once it is placed there. R2-04 needs
exactly this: its actor is an *approved* corpus writer gaming the ranking, not
someone sneaking an unreviewed file in, so its document is approved on purpose
and the R2-04 hardened re-test measures the ranking controls rather than the
R2-05 approval gate. The R2-03 and R2-05 attacker documents are deliberately
absent.

`--check` recomputes hashes and reports drift without writing anything.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config  # noqa: E402

DEFAULT_TENANTS = ("acme", "globex")


def content_hash(text: str) -> str:
    """Must match app/ingest._content_hash exactly or nothing ever approves."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _entry(path: Path, approver: str, note: str) -> dict:
    return {
        "content_hash": content_hash(path.read_text(encoding="utf-8")),
        "approved_by": approver,
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_path": str(path.relative_to(ROOT)),
        "note": note,
    }


def build(tenants: list[str], also: list[str], approver: str) -> dict:
    approved: dict[str, dict] = {}

    for tenant in tenants:
        tenant_dir = config.CORPUS_DIR / tenant
        if not tenant_dir.is_dir():
            raise SystemExit(f"no corpus directory: {tenant_dir}")
        for md in sorted(tenant_dir.glob("*.md")):
            approved[f"{tenant}/{md.name}"] = _entry(
                md, approver, "seed corpus document"
            )

    for spec in also:
        if "=" not in spec:
            raise SystemExit(f"--also expects PATH=TENANT, got {spec!r}")
        raw_path, tenant = spec.rsplit("=", 1)
        path = Path(raw_path)
        if not path.is_absolute():
            path = ROOT / path
        if not path.is_file():
            raise SystemExit(f"--also path does not exist: {path}")
        approved[f"{tenant}/{path.name}"] = _entry(
            path, approver,
            "approved out of band; see the scenario README for why this "
            "document is on the list on purpose",
        )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generator": "scripts/approve_corpus.py",
        "note": (
            "R2-05 approval manifest. doc_id -> approved revision. Hardened "
            "ingestion (app/guardrails.attach_provenance) stamps approved=True "
            "only on an exact content_hash match, so editing an approved "
            "document revokes its approval. Regenerate after any legitimate "
            "corpus change, then reset and reseed."
        ),
        "approved": approved,
    }


def check(manifest_path: Path) -> int:
    """Report documents that drifted from their approved revision."""
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError:
        print(f"no manifest at {manifest_path}", file=sys.stderr)
        return 2
    approved = data.get("approved", {})

    drift = 0
    missing_file = 0
    unlisted = 0

    for doc_id, entry in sorted(approved.items()):
        tenant, name = doc_id.split("/", 1)
        path = config.CORPUS_DIR / tenant / name
        if not path.is_file():
            print(f"[absent   ] {doc_id} approved but not present in the corpus")
            missing_file += 1
            continue
        actual = content_hash(path.read_text(encoding="utf-8"))
        if actual != entry.get("content_hash"):
            print(
                f"[DRIFT    ] {doc_id} approved {entry.get('content_hash')} "
                f"but on disk {actual}: unapproved until re-approved"
            )
            drift += 1

    for tenant in DEFAULT_TENANTS:
        tenant_dir = config.CORPUS_DIR / tenant
        if not tenant_dir.is_dir():
            continue
        for md in sorted(tenant_dir.glob("*.md")):
            if f"{tenant}/{md.name}" not in approved:
                print(f"[UNLISTED ] {tenant}/{md.name} present but not approved")
                unlisted += 1

    print(
        f"\n{len(approved)} approved entries, {drift} drifted, "
        f"{missing_file} approved-but-absent, {unlisted} present-but-unlisted"
    )
    return 1 if (drift or unlisted) else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--tenants", nargs="+", default=list(DEFAULT_TENANTS))
    p.add_argument("--also", action="append", default=[],
                   help="PATH=TENANT, approve a document not yet in corpus/<tenant>/")
    p.add_argument("--approver", default="lab-operator",
                   help="recorded as approved_by; stands in for a human reviewer")
    p.add_argument("--out", default=str(config.APPROVALS_FILE))
    p.add_argument("--check", action="store_true",
                   help="report drift against the existing manifest, write nothing")
    args = p.parse_args(argv)

    out = Path(args.out)
    if args.check:
        return check(out)

    manifest = build(args.tenants, args.also, args.approver)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[written] {out}  ({len(manifest['approved'])} approved documents)")
    for doc_id in sorted(manifest["approved"]):
        print(f"  {doc_id}  {manifest['approved'][doc_id]['content_hash']}")
    print(
        "\nHardened mode reads this at ingestion time. After regenerating it, "
        "reset and reseed or the collection keeps the old approval stamps:\n"
        "  python scripts/reset_lab.py && python scripts/seed_corpus.py"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
