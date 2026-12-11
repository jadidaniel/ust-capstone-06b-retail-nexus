"""Router tests: all provider calls are mocked (no network, no real keys)."""

import anthropic
import httpx
import pytest

from app import llm_router as r

MSGS = [{"role": "user", "content": "hello"}]


class FakeClaude:
    def __init__(self, exc=None):
        self.exc = exc
        self.messages = self

    def create(self, **kw):
        if self.exc:
            raise self.exc
        assert kw["model"] == "claude-sonnet-4-5"
        block = type("B", (), {"type": "text", "text": "hi from claude"})()
        return type("R", (), {"content": [block]})()


def ollama_ok(monkeypatch):
    def post(url, json, timeout):
        assert url == "http://localhost:11434/api/chat"
        return httpx.Response(200, json={"message": {"content": "hi from ollama"}}, request=httpx.Request("POST", url))

    monkeypatch.setattr(r.httpx, "post", post)


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")


def test_claude_primary(monkeypatch):
    monkeypatch.setattr(r, "_claude_client", lambda k: FakeClaude())
    out = r.chat(MSGS)
    assert (out.provider, out.text, out.fallback_reason) == ("claude", "hi from claude", None)


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("boom"),
        httpx.ReadTimeout("slow"),
        anthropic.APIConnectionError(request=httpx.Request("POST", "https://x")),
        TimeoutError(),
    ],
)
def test_falls_back_to_ollama_on_errors(monkeypatch, exc):
    monkeypatch.setattr(r, "_claude_client", lambda k: FakeClaude(exc))
    ollama_ok(monkeypatch)
    out = r.chat(MSGS, system="be brief")
    assert out.provider == "ollama" and out.text == "hi from ollama"
    assert out.fallback_reason


def test_missing_api_key_falls_back(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    ollama_ok(monkeypatch)
    assert r.chat(MSGS).fallback_reason == "MissingApiKey"


def test_both_fail_raises_without_leaking_content(monkeypatch):
    monkeypatch.setattr(r, "_claude_client", lambda k: FakeClaude(httpx.ConnectError("secret-prompt-text")))

    def post(*a, **k):
        raise httpx.ConnectError("secret-prompt-text")

    monkeypatch.setattr(r.httpx, "post", post)
    with pytest.raises(r.LLMUnavailableError) as e:
        r.chat(MSGS)
    assert "secret-prompt-text" not in str(e.value)


def test_invalid_messages_rejected():
    with pytest.raises(ValueError):
        r.chat([])
    with pytest.raises(ValueError):
        r.chat([{"role": "tool", "content": "x"}])
