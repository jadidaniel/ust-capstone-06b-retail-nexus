"""L1 - AI Gateway.

#1 OIDC-style auth + virtual keys   (signed, expiring tokens; scoped virtual API keys)
#2 Rate limits, $ budgets, circuit breaker
#3 ZDR / private endpoints

The token issuer here is a LOCAL DEMO stand-in for a real OIDC provider (HMAC-signed,
stdlib only). In production, verify_token() would validate the OIDC issuer's JWT instead.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from urllib.parse import urlparse

_SECRET = (os.getenv("GUARDRAIL_SECRET") or secrets.token_hex(32)).encode()
ISSUER = os.getenv("OIDC_ISSUER", "https://auth.ust-capstone.internal")


class AuthError(Exception):
    pass


class RateLimitError(Exception):
    pass


class BudgetError(Exception):
    pass


# ---------------- #1 tokens & virtual keys ----------------
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sign(payload_b64: str) -> str:
    return _b64(hmac.new(_SECRET, payload_b64.encode(), hashlib.sha256).digest())


def issue_token(user_id: str, role: str = "customer", ttl_s: int = 3600) -> str:
    payload = {"sub": user_id, "role": role, "iss": ISSUER, "exp": int(time.time()) + ttl_s}
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{p}.{_sign(p)}"


@dataclass(frozen=True)
class UserContext:
    user_id: str
    role: str  # "customer" | "supervisor"


def verify_token(token: str) -> UserContext:
    """Verify signature, expiry and issuer. Raises AuthError on any problem."""
    try:
        p, sig = token.split(".")
        if not hmac.compare_digest(sig, _sign(p)):
            raise AuthError("bad signature")
        payload = json.loads(_unb64(p))
    except AuthError:
        raise
    except Exception as exc:
        raise AuthError("malformed token") from exc
    if payload.get("exp", 0) < time.time():
        raise AuthError("token expired")
    if payload.get("iss") != ISSUER:
        raise AuthError("wrong issuer")
    if payload.get("role") not in ("customer", "supervisor") or not payload.get("sub"):
        raise AuthError("bad claims")
    return UserContext(payload["sub"], payload["role"])


class VirtualKeyStore:
    """Scoped virtual keys handed to services instead of the raw Anthropic key."""

    def __init__(self):
        self._keys: dict[str, dict] = {}

    def issue(self, owner: str, scopes: tuple[str, ...] = ("chat",), daily_budget_usd: float = 5.0) -> str:
        key = "vk-" + secrets.token_urlsafe(24)
        self._keys[hashlib.sha256(key.encode()).hexdigest()] = {
            "owner": owner, "scopes": set(scopes), "budget": daily_budget_usd}
        return key

    def resolve(self, key: str, scope: str) -> dict:
        meta = self._keys.get(hashlib.sha256(key.encode()).hexdigest())
        if not meta or scope not in meta["scopes"]:
            raise AuthError("invalid virtual key or scope")
        return meta


virtual_keys = VirtualKeyStore()


# ---------------- #2 rate limit, budget, circuit breaker ----------------
class RateLimiter:
    def __init__(self, rpm: int = 30):
        self.rpm = rpm
        self._hits: dict[str, deque] = defaultdict(deque)

    def check(self, user_id: str, now: float | None = None) -> None:
        now = now or time.time()
        q = self._hits[user_id]
        while q and q[0] <= now - 60:
            q.popleft()
        if len(q) >= self.rpm:
            raise RateLimitError(f"rate limit {self.rpm}/min exceeded")
        q.append(now)

    def reset(self):
        self._hits.clear()


class DailyBudget:
    def __init__(self, max_tokens: int = 200_000):
        self.max_tokens = max_tokens
        self._used: dict[tuple[str, str], int] = defaultdict(int)

    def record(self, user_id: str, tokens: int) -> None:
        self._used[(user_id, time.strftime("%Y-%m-%d"))] += tokens

    def check(self, user_id: str) -> None:
        if self._used[(user_id, time.strftime("%Y-%m-%d"))] >= self.max_tokens:
            raise BudgetError("daily token budget exhausted")

    def reset(self):
        self._used.clear()


class CircuitBreaker:
    """Trips to the local Ollama fallback after repeated primary failures or slow calls."""

    def __init__(self, threshold: int = 3, cooldown_s: float = 30.0, slow_s: float = 15.0):
        self.threshold, self.cooldown_s, self.slow_s = threshold, cooldown_s, slow_s
        self.failures, self.opened_at = 0, None

    def record(self, ok: bool, latency_s: float = 0.0) -> None:
        if ok and latency_s < self.slow_s:
            self.failures, self.opened_at = 0, None
            return
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = time.time()

    @property
    def use_fallback(self) -> bool:
        if self.opened_at is None:
            return False
        if time.time() - self.opened_at > self.cooldown_s:
            self.failures, self.opened_at = 0, None  # half-open: retry primary
            return False
        return True


rate_limiter = RateLimiter()
budget = DailyBudget()
breaker = CircuitBreaker()


# ---------------- #3 ZDR / private endpoint ----------------
def private_endpoint_status() -> dict:
    """True when LLM traffic goes through a private proxy (ANTHROPIC_BASE_URL) and the
    fallback is local Ollama - i.e. no data goes straight to a public endpoint."""
    base = os.getenv("ANTHROPIC_BASE_URL", "")
    host = urlparse(base).hostname or ""
    via_proxy = bool(host) and host != "api.anthropic.com"
    ollama_local = (urlparse(os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).hostname
                    in ("localhost", "127.0.0.1", "ollama"))
    return {"via_private_proxy": via_proxy, "ollama_local": ollama_local,
            "ok": via_proxy and ollama_local}
