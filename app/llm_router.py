"""LLM router: Claude primary -> local Ollama fallback (circuit breaker).

Every LLM call in this project must go through call_llm().
Config comes from the root .env file:
  ANTHROPIC_API_KEY   - API key (never logged)
  ANTHROPIC_BASE_URL  - optional LLM proxy server (read by the Anthropic SDK)
  ANTHROPIC_MODEL     - optional override of the model name
  OLLAMA_BASE_URL     - optional override of the Ollama chat endpoint
"""
import os
import time
from pathlib import Path

import httpx
from anthropic import Anthropic
from dotenv import load_dotenv

from app.guardrails.l1_gateway import breaker

# Load the .env that sits in the repo root (one level above app/).
# override=True: the project's .env (LLM proxy) wins over machine-wide settings.
load_dotenv(Path(__file__).resolve().parent.parent / ".env", override=True)

PRIMARY_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-gama")
FALLBACK_MODEL = "llama3.1:8b"
OLLAMA_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/api/chat")

CLAUDE_TIMEOUT_S = 20.0
OLLAMA_TIMEOUT_S = 90.0  # first call loads the 8B model into memory (slow)


def _call_claude(system_prompt: str, user_prompt: str, max_tokens: int) -> str:
    # max_retries=0: fail fast so the fallback kicks in quickly.
    client = Anthropic(
        api_key=os.environ["ANTHROPIC_API_KEY"],
        base_url=os.getenv("ANTHROPIC_BASE_URL") or None,
        timeout=CLAUDE_TIMEOUT_S,
        max_retries=0,
    )
    resp = client.messages.create(
        model=PRIMARY_MODEL,
        max_tokens=max_tokens,
        system=system_prompt,
        messages=[{"role": "user", "content": user_prompt}],
    )
    return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")


def _call_ollama(system_prompt: str, user_prompt: str) -> str:
    payload = {
        "model": FALLBACK_MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    r = httpx.post(OLLAMA_URL, json=payload, timeout=OLLAMA_TIMEOUT_S)
    r.raise_for_status()
    return r.json()["message"]["content"]


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 1200,
             allow_fallback: bool = True) -> dict:
    """Ask Claude; on any error fall back to local Ollama (unless allow_fallback=False).

    The circuit breaker (L1 #2) skips Claude while it is failing/slow and retries after a cooldown.
    Returns {"provider", "model", "text"} and, on fallback, "fallback_reason".
    """
    reason = "circuit breaker open"
    if not breaker.use_fallback:
        t0 = time.time()
        try:
            text = _call_claude(system_prompt, user_prompt, max_tokens)
            breaker.record(True, time.time() - t0)
            return {"provider": "claude", "model": PRIMARY_MODEL, "text": text}
        except Exception as exc:  # any API/network/timeout error
            breaker.record(False)
            reason = f"{type(exc).__name__}: {exc}"
    if not allow_fallback:
        raise RuntimeError(f"primary LLM unavailable ({reason})")
    text = _call_ollama(system_prompt, user_prompt)
    return {"provider": "ollama_fallback", "model": FALLBACK_MODEL,
            "fallback_reason": reason, "text": text}
