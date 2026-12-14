"""End-user session tokens (HMAC-signed, short-lived). Swap for real OIDC in production."""
from __future__ import annotations

import os
import secrets
import sys
import time

from app.guardrails.middleware import issue_obo_token, verify_obo_token

AUDIENCE = "retail-nexus-user"


class Auth:
    def __init__(self, key: bytes | None = None) -> None:
        env = os.getenv("AUTH_SIGNING_KEY")
        self.key = key or (env.encode() if env else secrets.token_bytes(32))

    def issue(self, user_id: str, role: str = "customer", ttl_s: int = 3600) -> str:
        return issue_obo_token(self.key, user_id, [f"role:{role}"], AUDIENCE, ttl_s=ttl_s)

    def verify(self, header: str | None) -> tuple[str, str]:
        """Return (user_id, role) from an 'Authorization: Bearer <token>' header."""
        if not header or not header.lower().startswith("bearer "):
            raise PermissionError("missing bearer token")
        try:
            claims = verify_obo_token(self.key, header[7:].strip(), AUDIENCE, time.time())
        except ValueError:
            raise PermissionError("invalid token") from None
        roles = [s[5:] for s in claims.get("scopes", []) if s.startswith("role:")]
        return claims["sub"], (roles[0] if roles else "customer")


if __name__ == "__main__":  # dev helper: AUTH_SIGNING_KEY=... python -m app.auth U-101 [role]
    if not os.getenv("AUTH_SIGNING_KEY"):
        sys.exit("Set AUTH_SIGNING_KEY first so the API can verify this token.")
    print(Auth().issue(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "customer"))
