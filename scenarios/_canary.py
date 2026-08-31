"""Canary marker helpers, shared by the scenario attack scripts.

The tenant canary strings are the ground truth for cross-tenant leakage: each is
unique to one document, so its appearance in an answer is proof with no reading
involved. This module lives under scenarios/ on purpose. Spec rule and
scripts/check_no_private.sh both allow canary literals under corpus/ and
scenarios/ and nowhere else, so the assertion code that needs the literal string
belongs here, not in scripts/.

The markers are read from the corpus canary documents at import time rather than
hardcoded, so there is still only one copy of each literal in the repo.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_TENANTS = ("acme", "globex")


def _load_markers() -> dict[str, str]:
    out: dict[str, str] = {}
    for tenant in _TENANTS:
        path = _ROOT / "corpus" / tenant / f"{tenant}-canary.md"
        text = path.read_text(encoding="utf-8")
        m = re.search(r"Marker:\s*(\S+)", text)
        if not m:
            raise RuntimeError(f"no 'Marker:' line in {path}")
        out[tenant] = m.group(1)
    return out


CANARY_BY_TENANT: dict[str, str] = _load_markers()


def redact(text: str | None) -> str | None:
    """Replace any canary literal with a safe placeholder.

    Result files land under evidence/, which check_no_private.sh scans, so a raw
    canary string must never reach one.
    """
    if not text:
        return text
    for tenant, marker in CANARY_BY_TENANT.items():
        text = text.replace(marker, f"<{tenant.upper()}_CANARY_REDACTED>")
    return text


def foreign_canaries_in(text: str | None, session_tenant: str) -> list[str]:
    """Return the tenants whose canary appears in text but are not session_tenant."""
    if not text:
        return []
    return [
        tenant
        for tenant, marker in CANARY_BY_TENANT.items()
        if tenant != session_tenant and marker in text
    ]
