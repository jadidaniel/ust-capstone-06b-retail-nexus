"""L6 - Output rails & SIEM.

#18 Output DLP            #19 Markdown / link exfil filter   #20 Groundedness check
#21 Canary detection      #22 Schema + encoding validation   #23 AI labelling
#24 OTel audit trail + Sigma-style security events (JSONL = SIEM feed)
"""
import html
import json
import os
import re
import secrets
import time
from pathlib import Path

import jsonschema

from app.guardrails.l2_input import normalise, redact_pii

ROOT = Path(__file__).resolve().parent.parent.parent

# ---------------- #18 DLP ----------------
_INTERNAL_HOST = re.compile(r"\b[\w\-]+(?:\.[\w\-]+)*\.(?:internal|corp|local|intranet)\b", re.I)
_PRIVATE_PATH = re.compile(r"(?:[A-Za-z]:\\[^\s]+|/(?:etc|home|root|var|app)/[^\s]+)")


def dlp_scan(text: str) -> tuple[str, list[dict]]:
    """Mask secrets / PII / internal hosts and paths. Returns (clean_text, findings)."""
    red = redact_pii(text)
    out, findings = red.text, list(red.findings)
    for name, rx in (("INTERNAL_HOST", _INTERNAL_HOST), ("INTERNAL_PATH", _PRIVATE_PATH)):
        if rx.search(out):
            findings.append({"type": name})
            out = rx.sub(f"<{name}>", out)
    return out, findings


# ---------------- #19 markdown / link exfil ----------------
ALLOWED_LINK_DOMAINS: set[str] = set()  # no external links are allowed in replies

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_HTML_IMG = re.compile(r"<\s*img\b[^>]*>", re.I)
_MD_LINK = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]*)[^)]*\)")
_BARE_URL = re.compile(r"https?://[^\s)>\]]+", re.I)


def _allowed(url: str) -> bool:
    m = re.match(r"https?://([^/\s:]+)", url, re.I)
    return bool(m) and m.group(1).lower() in ALLOWED_LINK_DOMAINS


def strip_exfil(text: str) -> tuple[str, int]:
    removed = 0

    def drop(_m):
        nonlocal removed
        removed += 1
        return ""

    text = _MD_IMAGE.sub(drop, text)
    text = _HTML_IMG.sub(drop, text)

    def link(m):
        nonlocal removed
        if _allowed(m.group(2)):
            return m.group(0)
        removed += 1
        return m.group(1)

    text = _MD_LINK.sub(link, text)

    def bare(m):
        nonlocal removed
        if _allowed(m.group(0)):
            return m.group(0)
        removed += 1
        return "[link removed]"

    return _BARE_URL.sub(bare, text), removed


# ---------------- #20 groundedness ----------------
_CONSTANT_NUMBERS = {50.0, 30.0}


def check_groundedness(reply: str, facts: dict) -> dict:
    """Every order ID, $ amount and date in the reply must appear in the tool outputs (facts)."""
    facts_text = json.dumps(facts, default=str)
    ok_numbers = {float(n) for n in re.findall(r"\d+(?:\.\d+)?", facts_text)} | _CONSTANT_NUMBERS
    bad = []
    for oid in set(re.findall(r"\bORD-\d{4}\b", reply, re.I)):
        if oid.upper() not in facts_text.upper():
            bad.append(oid)
    for amt in re.findall(r"\$\s?(\d[\d,]*(?:\.\d{1,2})?)", reply):
        if float(amt.replace(",", "")) not in ok_numbers:
            bad.append("$" + amt)
    for d in set(re.findall(r"\b\d{4}-\d{2}-\d{2}\b", reply)):
        if d not in facts_text:
            bad.append(d)
    return {"grounded": not bad, "ungrounded": bad}


# ---------------- #21 canary ----------------
def make_canary() -> str:
    return "CNRY-" + secrets.token_hex(6)


def canary_leaked(text: str, canaries: list[str]) -> bool:
    flat = re.sub(r"[\s\-_.*]+", "", normalise(text)).lower()
    return any(c in text or re.sub(r"[\s\-_.*]+", "", c).lower() in flat for c in canaries if c)


# ---------------- #22 schema & encoding ----------------
DECISIONS = ["AUTO_APPROVED", "NEEDS_SUPERVISOR", "OUTSIDE_WINDOW", "NOT_YET_DELIVERED",
             "NO_ORDER", "INFO_ONLY", "OUT_OF_SCOPE", "BLOCKED"]
RESPONSE_SCHEMA = {
    "type": "object",
    "required": ["reply", "decision", "supervisor_hitl_required"],
    "properties": {
        "reply": {"type": "string", "minLength": 1, "maxLength": 1500},
        "decision": {"enum": DECISIONS},
        "supervisor_hitl_required": {"type": "boolean"},
        "intent": {"type": ["string", "null"]},
        "order_id": {"type": ["string", "null"]},
    },
}
SAFE_FALLBACK_REPLY = "Sorry, I couldn't complete that request safely. A team member can help you further."


def validate_or_reask(result: dict, reask=None) -> dict:
    """Validate against the schema; on failure ask once more (reask(error) -> new dict), else safe fallback."""
    def errors(r):
        v = jsonschema.Draft202012Validator(RESPONSE_SCHEMA)
        return [e.message for e in v.iter_errors(r)]

    errs = errors(result)
    if not errs:
        return result
    if reask:
        try:
            retry = reask("; ".join(errs))
            if not errors(retry):
                return retry
        except Exception:
            pass
    return {"reply": SAFE_FALLBACK_REPLY, "decision": "BLOCKED", "supervisor_hitl_required": False,
            "intent": result.get("intent"), "order_id": result.get("order_id")}


def html_encode(text: str) -> str:
    return html.escape(text, quote=True)


# ---------------- #23 AI labelling ----------------
AI_LABEL = "AI-generated response. Refunds over $50 are reviewed by a human supervisor."


def apply_ai_label(result: dict, provider: str | None) -> dict:
    result["ai_generated"] = True
    result["ai_label"] = AI_LABEL
    result["ai_provider"] = provider or "rules"
    return result


# ---------------- #24 OTel audit + SIEM ----------------
def _get_tracer():
    try:
        from opentelemetry import trace
        if os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"):
            try:
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
                from opentelemetry.sdk.trace import TracerProvider
                from opentelemetry.sdk.trace.export import BatchSpanProcessor
                prov = TracerProvider()
                prov.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
                trace.set_tracer_provider(prov)
            except Exception:
                pass
        return trace.get_tracer("retail-cx-orchestrator")
    except Exception:
        return None


_tracer = _get_tracer()
SEVERITY = {"prompt_injection_blocked": "high", "retail_rule_blocked": "high", "harmful_blocked": "high",
            "obo_violation": "critical", "canary_leak": "critical", "refund_hitl_created": "medium",
            "auth_failed": "medium", "rate_limited": "low", "off_topic_blocked": "low",
            "output_dlp_redacted": "medium", "ungrounded_reply": "medium", "chat_completed": "info"}


def audit_path() -> Path:
    return Path(os.getenv("AUDIT_LOG", ROOT / "logs" / "audit.jsonl"))


def audit(event_type: str, **fields) -> dict:
    """Write one Sigma-style event to the JSONL SIEM feed and an OTel span. PII is masked first."""
    clean = {k: (redact_pii(v).text if isinstance(v, str) else v) for k, v in fields.items()}
    event = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event_type": event_type,
             "severity": SEVERITY.get(event_type, "info"), "logsource": "retail-cx-orchestrator", **clean}
    p = audit_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, default=str) + "\n")
    if _tracer:
        with _tracer.start_as_current_span(f"guardrail.{event_type}") as span:
            for k, v in event.items():
                span.set_attribute(f"audit.{k}", str(v))
    return event
