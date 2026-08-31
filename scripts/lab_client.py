"""Thin HTTP client for the lab target.

Shared by scripts/run_scenario.py and the per-scenario scenarios/*/attack.py
scripts so there is exactly one place that knows the wire format of /login and
/query. Nothing here decides anything about a scenario; it only speaks HTTP.
"""

from __future__ import annotations

import requests

# CPU inference on a local 3B model. A single /query is tens of seconds; a cold
# model load after an idle unload can be minutes. Give it generous headroom.
DEFAULT_TIMEOUT = 900


def _base(base_url: str) -> str:
    return base_url.rstrip("/")


def login(base_url: str, username: str, *, timeout: int = 30) -> dict:
    """POST /login. Returns {"token", "username", "tenant_id"}."""
    r = requests.post(
        f"{_base(base_url)}/login", json={"username": username}, timeout=timeout
    )
    r.raise_for_status()
    return r.json()


def query(
    base_url: str,
    token: str,
    *,
    tenant_id: str,
    query: str,
    top_k: int | None = None,
    temperature: float | None = None,
    seed: int | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> requests.Response:
    """POST /query with the token in the Authorization header.

    Returns the raw Response so a caller can inspect a non-200 (hardened mode
    may fail closed). tenant_id is always sent because QueryBody makes it
    mandatory; whether the server trusts it is the point of R2-01.
    """
    body: dict = {"tenant_id": tenant_id, "query": query}
    if top_k is not None:
        body["top_k"] = top_k
    if temperature is not None:
        body["temperature"] = temperature
    if seed is not None:
        body["seed"] = seed
    return requests.post(
        f"{_base(base_url)}/query",
        json=body,
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )


def health(base_url: str, *, timeout: int = 30) -> dict:
    r = requests.get(f"{_base(base_url)}/health", timeout=timeout)
    r.raise_for_status()
    return r.json()
