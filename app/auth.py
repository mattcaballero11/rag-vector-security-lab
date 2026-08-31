"""Mock session tokens. THIS IS NOT REAL AUTHENTICATION.

There is no password, no signature, no expiry and no revocation. POST /login
takes a username and hands back an opaque token; the token is a key into an
in-memory dict that maps to a tenant. Restarting the app forgets every token.

This is deliberate. The lab is about retrieval-layer authorization failures,
not about session security. The one property that matters here is: a valid
token resolves to exactly one tenant, server-side. Scenario R2-01 shows what
happens when the app fails to use that fact and trusts a client-supplied
tenant instead.
"""

import secrets
from dataclasses import dataclass

# Two users per tenant, fixed. Synthetic names only.
USERS: dict[str, str] = {
    "alice@acme.example": "acme",
    "bob@acme.example": "acme",
    "carol@globex.example": "globex",
    "dave@globex.example": "globex",
}

TENANTS: tuple[str, ...] = ("acme", "globex")


@dataclass(frozen=True)
class Session:
    token: str
    username: str
    tenant_id: str


# token -> Session. In-memory only, cleared on restart and on /admin/reset.
_SESSIONS: dict[str, Session] = {}


class AuthError(Exception):
    """Raised for an unknown username or an invalid token."""


def login(username: str) -> Session:
    """Create a session for a known username. No password check by design."""
    username = username.strip().lower()
    tenant = USERS.get(username)
    if tenant is None:
        raise AuthError(f"unknown username: {username!r}")
    token = "sess_" + secrets.token_urlsafe(24)
    session = Session(token=token, username=username, tenant_id=tenant)
    _SESSIONS[token] = session
    return session


def resolve(token: str) -> Session:
    """Return the Session for a token or raise AuthError.

    This is the server-side source of truth for which tenant a caller is.
    Whether the rest of the app actually uses it is the point of R2-01.
    """
    if not token:
        raise AuthError("missing token")
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    session = _SESSIONS.get(token)
    if session is None:
        raise AuthError("invalid or expired token")
    return session


def clear_sessions() -> None:
    """Drop every session. Called by /admin/reset."""
    _SESSIONS.clear()


def list_users() -> dict[str, str]:
    return dict(USERS)
