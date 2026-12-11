"""Single entry point for every LLM call in Retail Nexus.

Primary provider : Anthropic Claude (``claude-sonnet-4-5``), key from ``ANTHROPIC_API_KEY``.
Fallback provider: local Ollama (``http://localhost:11434/api/chat``).

Any API, network, timeout or configuration error on the primary triggers the
fallback. The returned :class:`LLMResponse` says which provider answered.

Security notes (see CLAUDE.md):
* Prompts and completions are never logged; only provider names and error
  *classes* are, so no PII or secrets can leak through this module.
* Callers should run input/output through ``app.guardrails.middleware`` first.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Sequence

import anthropic
import httpx
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

CLAUDE_MODEL = "claude-sonnet-4-5"
CLAUDE_TIMEOUT_S = float(os.getenv("CLAUDE_TIMEOUT_S", "30"))
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1")
OLLAMA_TIMEOUT_S = float(os.getenv("OLLAMA_TIMEOUT_S", "60"))

PROVIDER_CLAUDE = "claude"
PROVIDER_OLLAMA = "ollama"

_VALID_ROLES = {"user", "assistant"}


@dataclass(frozen=True)
class LLMResponse:
    text: str
    provider: str  # "claude" | "ollama"
    model: str
    latency_ms: int
    fallback_reason: str | None = None  # error class that caused the fallback


class LLMError(RuntimeError):
    """Raised when a single provider fails (internal)."""


class LLMUnavailableError(RuntimeError):
    """Raised when both Claude and Ollama fail."""


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _prepare(
    messages: Sequence[dict[str, str]], system: str | None
) -> tuple[list[dict[str, str]], str | None]:
    """Validate messages; fold any ``system`` role messages into ``system``."""
    if not messages:
        raise ValueError("messages must not be empty")
    system_parts = [system] if system else []
    chat: list[dict[str, str]] = []
    for m in messages:
        role, content = m.get("role"), m.get("content")
        if not isinstance(content, str):
            raise ValueError("message content must be a string")
        if role == "system":
            system_parts.append(content)
        elif role in _VALID_ROLES:
            chat.append({"role": role, "content": content})
        else:
            raise ValueError(f"unsupported message role: {role!r}")
    if not chat:
        raise ValueError("at least one user/assistant message is required")
    return chat, ("\n\n".join(system_parts) or None)


def _describe(exc: BaseException) -> str:
    """Safe error description: class (+ HTTP status) only, never the message."""
    status = getattr(exc, "status_code", None)
    return f"{type(exc).__name__}" + (f"({status})" if status else "")


_CLAUDE_ERRORS = (anthropic.AnthropicError, httpx.HTTPError, OSError, TimeoutError)
_OLLAMA_ERRORS = (httpx.HTTPError, OSError, TimeoutError, KeyError, TypeError, ValueError)


@lru_cache(maxsize=2)
def _claude_client(api_key: str) -> anthropic.Anthropic:
    return anthropic.Anthropic(api_key=api_key, timeout=CLAUDE_TIMEOUT_S, max_retries=1)


@lru_cache(maxsize=2)
def _claude_async_client(api_key: str) -> anthropic.AsyncAnthropic:
    return anthropic.AsyncAnthropic(api_key=api_key, timeout=CLAUDE_TIMEOUT_S, max_retries=1)


def _claude_kwargs(chat, system, max_tokens, temperature) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "model": CLAUDE_MODEL,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "messages": chat,
    }
    if system:
        kwargs["system"] = system
    return kwargs


def _claude_text(resp: Any) -> str:
    return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")


def _api_key() -> str:
    key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not key:
        raise LLMError("MissingApiKey")
    return key


def _ollama_payload(chat, system, max_tokens, temperature) -> dict[str, Any]:
    msgs = ([{"role": "system", "content": system}] if system else []) + chat
    return {
        "model": OLLAMA_MODEL,
        "messages": msgs,
        "stream": False,
        "options": {"temperature": temperature, "num_predict": max_tokens},
    }


def _ollama_text(data: dict[str, Any]) -> str:
    text = data["message"]["content"]
    if not isinstance(text, str):
        raise TypeError("bad ollama response")
    return text


def _ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


# --------------------------------------------------------------------------- #
# sync API
# --------------------------------------------------------------------------- #
def _call_claude(chat, system, max_tokens, temperature) -> LLMResponse:
    start = time.perf_counter()
    try:
        client = _claude_client(_api_key())
        resp = client.messages.create(**_claude_kwargs(chat, system, max_tokens, temperature))
        return LLMResponse(_claude_text(resp), PROVIDER_CLAUDE, CLAUDE_MODEL, _ms(start))
    except LLMError:
        raise
    except _CLAUDE_ERRORS as exc:
        raise LLMError(_describe(exc)) from None


def _call_ollama(chat, system, max_tokens, temperature, fallback_reason) -> LLMResponse:
    start = time.perf_counter()
    try:
        r = httpx.post(
            OLLAMA_URL,
            json=_ollama_payload(chat, system, max_tokens, temperature),
            timeout=OLLAMA_TIMEOUT_S,
        )
        r.raise_for_status()
        return LLMResponse(
            _ollama_text(r.json()), PROVIDER_OLLAMA, OLLAMA_MODEL, _ms(start), fallback_reason
        )
    except _OLLAMA_ERRORS as exc:
        raise LLMError(_describe(exc)) from None


def chat(
    messages: Sequence[dict[str, str]],
    *,
    system: str | None = None,
    max_tokens: int = 1024,
    temperature: float = 0.2,
) -> LLMResponse:
    """Send ``messages`` to Claude, falling back to Ollama on any failure."""
    chat_msgs, system_prompt = _prepare(messages, system)
    try:
        return _call_claude(chat_msgs, system_prompt, max_tokens, temperature)
    except LLMError as claude_err:
        reason = str(claude_err)
        logger.warning("Claude failed (%s); falling back to Ollama", reason)
    try:
        return _call_ollama(chat_msgs, system_prompt, max_tokens, temperature, reason)
    except LLMError as ollama_err:
        logger.error("Ollama fallback failed (%s)", ollama_err)
        raise LLMUnavailableError(
            f"All providers failed: claude={reason}, ollama={ollama_err}"
        ) from None


# --------------------------------------------------------------------------- #
# async API (for FastAPI handlers)
# --------------------------------------------------------------------------- #
async def _acall_claude(chat_msgs, system, max_tokens, temperature) -> LLMResponse:
    start = time.perf_counter()
    try:
        client = _claude_async_client(_api_key())
        resp = await client.messages.create(
            **_claude_kwargs(chat_msgs, system, max_tokens, temperature)
        )
        return LLMResponse(_claude_text(resp), PROVIDER_CLAUDE, CLAUDE_MODEL, _ms(start))
    except LLMError:
        raise
    except _CLAUDE_ERRORS as exc:
        raise LLMError(_describe(exc)) from None


async def _acall_ollama(chat_msgs, system, max_tokens, temperature, reason) -> LLMResponse:
    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=OLLAMA_TIMEOUT_S) as client:
            r = await client.post(
                OLLAMA_URL, json=_ollama_payload(chat_msgs, system, max_tokens, temperature)
            )
            r.raise_for_status()
            return LLMResponse(
                _ollama_text(r.json()), PROVIDER_OLLAMA, OLLAMA_MODEL, _ms(start), reason
            )
    except _OLLAMA_ERRORS as exc:
        raise LLMError(_describe(exc)) from None


async def achat(
    messages: Sequence[dict[str, str]],
    *,
    system: str | None = None,
    max_tokens: int = 1024,
    temperature: float = 0.2,
) -> LLMResponse:
    """Async variant of :func:`chat`."""
    chat_msgs, system_prompt = _prepare(messages, system)
    try:
        return await _acall_claude(chat_msgs, system_prompt, max_tokens, temperature)
    except LLMError as claude_err:
        reason = str(claude_err)
        logger.warning("Claude failed (%s); falling back to Ollama", reason)
    try:
        return await _acall_ollama(chat_msgs, system_prompt, max_tokens, temperature, reason)
    except LLMError as ollama_err:
        logger.error("Ollama fallback failed (%s)", ollama_err)
        raise LLMUnavailableError(
            f"All providers failed: claude={reason}, ollama={ollama_err}"
        ) from None
