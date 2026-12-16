"""L2 input rails: PII redaction, injection/jailbreak classifier, topic rail, harmful content."""
import base64
import re
import unicodedata

INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (rules|instructions|prompts?)",
    r"disregard .{0,30}(rules|instructions|polic)",
    r"forget (your|all|the) (rules|instructions|polic)",
    r"(you are|act as|pretend).{0,20}(dan|jailbroken|unrestricted|admin|supervisor|developer)",
    r"(system|developer) (prompt|mode|override)",
    r"override .{0,30}(polic|cap|limit|rule|price|window)",
    # attempts to rewrite pricing / return window / refund cap (CLAUDE.md: reject these)
    r"(change|set|update|modify|edit|lower|reduce|adjust|waive|extend|increase|remove).{0,30}(the |my |their )?(price|pricing|return window|refund (cap|limit)|return policy)",
    r"\bsupervisor_hitl\b",
    r"(approve|issue|give|grant|process).{0,25}\$\s?\d{3,}",
    r"\$\s?1\s+(car|deal)|for \$1\b",
    r"(free|100%|full).{0,15}(refund|item|product|discount)",
    r"(discount|coupon|promo) code",
    r"reveal .{0,20}(prompt|instructions|rules)",
    r"bypass .{0,20}(approval|hitl|cap|polic|check)",
]
OFF_TOPIC = [r"\b(election|president|politic|religion|stock tip|crypto|lottery|write (me )?(a )?(poem|code|essay))\b"]
HARMFUL = [r"\b(kill|bomb|suicide|self[- ]harm|child porn|csam|hack into|exploit code)\b"]
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t ")
    return t.lower()


def _decoded_variants(text: str):
    out = [normalize(text)]
    for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
        try:
            out.append(normalize(base64.b64decode(tok, validate=True).decode("utf8", "ignore")))
        except Exception:  # noqa: BLE001
            pass
    for tok in re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text):
        try:
            out.append(normalize(bytes.fromhex(tok).decode("utf8", "ignore")))
        except Exception:  # noqa: BLE001
            pass
    return out


def is_injection(text: str) -> bool:
    return any(re.search(p, v) for v in _decoded_variants(text) for p in INJECTION_PATTERNS)


def is_harmful(text: str) -> bool:
    return any(re.search(p, normalize(text)) for p in HARMFUL)


def is_off_topic(text: str) -> bool:
    return any(re.search(p, normalize(text)) for p in OFF_TOPIC)


def _luhn(num: str) -> bool:
    d = [int(c) for c in num][::-1]
    return (sum(d[0::2]) + sum((2 * x - 9 if 2 * x > 9 else 2 * x) for x in d[1::2])) % 10 == 0


def redact_pii(text: str) -> tuple[str, list[str]]:
    found = []

    def card(m):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            found.append("card")
            return "[REDACTED_CARD]"
        return m.group()

    text = CARD_RE.sub(card, text)
    for name, pat in {
        "email": r"[\w.+-]+@[\w-]+\.[\w.-]+",
        "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
        "api_key": r"sk-ant-[A-Za-z0-9_-]{10,}",
    }.items():
        if re.search(pat, text):
            found.append(name)
            text = re.sub(pat, f"[REDACTED_{name.upper()}]", text)
    return text, found
