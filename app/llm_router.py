"""Claude primary -> Ollama local fallback (circuit breaker). All LLM calls go through here."""
import os
import time

import httpx

PRIMARY_MODEL = os.getenv("PRIMARY_MODEL", "claude-haiku-4-5")
FALLBACK_MODEL = "llama3.1:8b"
OLLAMA_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/api/chat")

_fail_count = 0
_open_until = 0.0  # circuit breaker: skip Claude until this time after repeated failures


def call_llm(system_prompt: str, user_prompt: str, max_tokens: int = 1200) -> dict:
    global _fail_count, _open_until
    reason = "circuit_open"
    if time.time() >= _open_until:
        try:
            from anthropic import Anthropic

            client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"], timeout=20.0)
            resp = client.messages.create(
                model=PRIMARY_MODEL,
                max_tokens=max_tokens,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
            _fail_count = 0
            # Some models emit thinking blocks first; take the text blocks only.
            text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
            return {"provider": "claude", "model": PRIMARY_MODEL, "text": text}
        except Exception as exc:  # noqa: BLE001
            reason = str(exc)
            _fail_count += 1
            if _fail_count >= 3:
                _open_until = time.time() + 60
    payload = {
        "model": FALLBACK_MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    r = httpx.post(OLLAMA_URL, json=payload, timeout=30.0)
    r.raise_for_status()
    return {
        "provider": "ollama_fallback",
        "model": FALLBACK_MODEL,
        "fallback_reason": reason,
        "text": r.json()["message"]["content"],
    }
