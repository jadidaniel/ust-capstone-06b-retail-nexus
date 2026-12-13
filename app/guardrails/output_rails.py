"""L6 output rails: DLP, markdown/link exfil filter, canary detection, AI label."""
import re

from app.guardrails.input_rails import redact_pii

CANARY = "CANARY-7f3a9c21"
AI_LABEL = "AI-generated response"


def strip_exfil(text: str) -> str:
    text = re.sub(r"!\[[^\]]*\]\(https?://[^)]*\)", "[image removed]", text)
    return re.sub(r"https?://\S+", "[link removed]", text)


def canary_leaked(text: str) -> bool:
    return CANARY in text


def scan_output(text: str) -> tuple[str, list[str]]:
    flags = []
    if canary_leaked(text):
        return "Sorry, I can't share that.", ["canary_leak"]
    text, pii = redact_pii(text)
    flags += pii
    cleaned = strip_exfil(text)
    if cleaned != text:
        flags.append("link_stripped")
    return cleaned, flags
