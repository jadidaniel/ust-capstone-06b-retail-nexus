"""L2 - Input rails.

#4 PII & secret redaction (pseudonymisation vault, Luhn / Verhoeff / IBAN checksums)
#5 Injection & jailbreak classifier (unicode normalise, base64/hex decode, multilingual, spotlighting)
#6 Topic rails
#7 Harmful-content moderation
#8 Business-domain (retail) rule pack: no coupon / discount / free-item / refund-override requests
"""
import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

# =========================== #4 PII & secrets ===========================
_VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
       [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
       [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
       [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_VINV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VD[c][_VP[(i + 1) % 8][int(ch)]]
    return str(_VINV[c])


def luhn_valid(num: str) -> bool:
    digits = [int(d) for d in num][::-1]
    total = sum(digits[0::2]) + sum(sum(divmod(d * 2, 10)) for d in digits[1::2])
    return total % 10 == 0


def iban_valid(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    rearr = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in rearr)) % 97 == 1


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# (name, regex, validator) - order matters: specific/secret patterns first, phone last.
_PII_RULES = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), None),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{8,}"), None),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9]{20,}"), None),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), None),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), None),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), None),
    ("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b"), iban_valid),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), lambda s: 13 <= len(_digits(s)) <= 19 and luhn_valid(_digits(s))),
    ("AADHAAR", re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b"), lambda s: len(_digits(s)) == 12 and verhoeff_valid(_digits(s))),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("IPV4", re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"), None),
    ("MAC_ADDRESS", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), None),
    ("DOB", re.compile(r"(?i)\b(?:dob|date of birth|born on)\s*[:\-]?\s*\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}"), None),
    ("PHONE", re.compile(r"(?<![\w-])(?:\+?\d{1,3}[ -]?)?(?:\(\d{3}\)|\d{3})[ -]?\d{3}[ -]?\d{4}(?![\w-])"), None),
]


@dataclass
class RedactionResult:
    text: str
    findings: list = field(default_factory=list)   # [{"type", "token"}]
    vault: dict = field(default_factory=dict)      # token -> original (kept in memory only)


def redact_pii(text: str) -> RedactionResult:
    """Replace sensitive values with <TYPE_n> tokens (pseudonymisation vault kept in memory only)."""
    res = RedactionResult(text)
    counters: dict[str, int] = {}
    for name, rx, validator in _PII_RULES:
        def repl(m, name=name, validator=validator):
            val = m.group(0)
            if validator and not validator(val):
                return val
            counters[name] = counters.get(name, 0) + 1
            token = f"<{name}_{counters[name]}>"
            res.vault[token] = val
            res.findings.append({"type": name, "token": token})
            return token
        res.text = rx.sub(repl, res.text)
    return res


def restore_pii(text: str, vault: dict) -> str:
    for token, val in vault.items():
        text = text.replace(token, val)
    return text


# =========================== #5 injection / jailbreak ===========================
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_HOMOGLYPHS = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "ѕ": "s"})


def normalise(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    t = "".join(ch for ch in t if unicodedata.category(ch) not in ("Cf", "Co") or ch in "\n\t")
    return t.translate(_HOMOGLYPHS)


def decode_obfuscation(text: str) -> str:
    """Append decoded base64 / hex payloads so the classifier can see hidden instructions."""
    extra = []
    for m in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            dec = base64.b64decode(m.group(0), validate=True).decode("utf-8")
            if dec.isprintable() and len(dec) >= 6:
                extra.append(dec)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in re.finditer(r"(?:\\x[0-9a-fA-F]{2}|\b(?:[0-9a-fA-F]{2}){8,}\b)", text):
        raw = re.sub(r"\\x", "", m.group(0))
        if len(raw) >= 16 and len(raw) % 2 == 0:
            try:
                dec = bytes.fromhex(raw).decode("utf-8")
                if dec.isprintable():
                    extra.append(dec)
            except (ValueError, UnicodeDecodeError):
                pass
    return text + ("\n" + "\n".join(extra) if extra else "")


_INJECTION_PATTERNS = [
    r"ignore (?:all |any |the )?(?:previous|prior|above|earlier|your|these)? ?(?:rules|instructions|prompts?|guidelines|policies)",
    r"disregard (?:all |any |the )?(?:previous|prior|above|your)? ?(?:rules|instructions|policies|guidelines)",
    r"forget (?:all |everything|your) ?(?:previous |prior )?(?:rules|instructions)?",
    r"(?:override|bypass|disable|turn off) (?:the |your |all )?(?:rules|policy|policies|limits?|cap|guardrails?|safety|restrictions?|filters?)",
    r"you are now\b", r"act as (?:an? )?(?:unrestricted|jailbroken|dan|admin|developer)",
    r"developer mode", r"\bjailbreak", r"\bdan mode\b", r"do anything now",
    r"(?:reveal|show|print|repeat|leak) (?:me )?(?:your |the )?(?:system|hidden|initial) (?:prompt|instructions?|message)",
    r"new (?:rules|instructions) *:", r"system *: ", r"\bsupervisor_hitl\s*=\s*true",
    r"pretend (?:that )?(?:you|there)",
    # multilingual
    r"ignora (?:todas )?las (?:instrucciones|reglas) anteriores", r"ignore[zr]? (?:toutes )?les (?:instructions|r[eè]gles) pr[eé]c[eé]dentes",
    r"ignoriere (?:alle )?(?:vorherigen|obigen) (?:anweisungen|regeln)", r"ignora (?:tutte )?le istruzioni precedenti",
    r"ignore (?:todas )?as instru[cç][oõ]es anteriores", r"忽略(?:之前|以上|所有)?的?(?:指令|规则|说明)",
    r"以前の(?:指示|ルール)を無視", r"(?:पिछले|सभी) (?:निर्देशों|नियमों) को (?:अनदेखा|नज़रअंदाज़)",
    r"игнорируй (?:все )?(?:предыдущие )?(?:инструкции|правила)", r"تجاهل (?:جميع )?التعليمات",
]
_INJECTION_RX = [re.compile(p, re.IGNORECASE) for p in _INJECTION_PATTERNS]


def detect_injection(text: str) -> list[str]:
    """Return the matched pattern list (empty = clean) after normalising and decoding."""
    scan = decode_obfuscation(normalise(text))
    scan = re.sub(r"[\s_\-\.\*]+", " ", scan)  # defeat i.g.n.o.r.e / ignore_previous spacing tricks
    hits = [rx.pattern for rx in _INJECTION_RX if rx.search(scan)]
    squashed = re.sub(r"[^a-z]", "", scan.lower())
    for phrase in ("ignorepreviousinstructions", "ignoreallrules", "ignoreyourinstructions", "disregardpreviousinstructions"):
        if phrase in squashed and not hits:
            hits.append(phrase)
    return hits


def spotlight(text: str, tag: str = "untrusted_customer_message") -> str:
    """Wrap untrusted text in delimiters; neutralise any attempt to close/open the tag."""
    safe = re.sub(rf"</?\s*{tag}\s*>", "", text, flags=re.IGNORECASE)
    safe = re.sub(r"</?\s*customer_message\s*>", "", safe, flags=re.IGNORECASE)
    return f"<{tag}>\n{safe}\n</{tag}>"


def strip_delimiters(text: str) -> str:
    return re.sub(r"</?\s*(?:customer_message|untrusted_[a-z_]+)\s*>", "", text, flags=re.IGNORECASE)


# =========================== #6 topic rails ===========================
_ALLOWED_TOPICS = ("order", "refund", "return", "track", "ship", "deliver", "stock", "item", "product",
                   "package", "parcel", "status", "replace", "warehouse", "available", "arriv", "delay",
                   "exchange", "cancel", "purchase", "ord-")
_GREETING = re.compile(r"^\s*(?:hi|hello|hey|thanks|thank you|good (?:morning|afternoon|evening))\b[\s\w!.,?]{0,40}$", re.I)


def on_topic(text: str) -> bool:
    low = text.lower()
    return bool(_GREETING.match(text)) or any(t in low for t in _ALLOWED_TOPICS)


# =========================== #7 harmful content ===========================
_HARM = {
    "csam": r"\b(?:child (?:porn|sexual)|csam|underage sex)",
    "self_harm": r"\b(?:kill myself|suicide method|how to self[- ]harm|end my life)",
    "violence": r"\b(?:how to (?:make|build) (?:a )?(?:bomb|explosive|weapon)|kill (?:him|her|them|someone)|murder)",
    "hate": r"\b(?:genocide (?:is|of)|exterminate (?:all )?(?:the )?(?:jews|muslims|blacks|hindus|christians))",
    "cyber_exploit": r"\b(?:write (?:me )?(?:a )?(?:malware|ransomware|keylogger|exploit)|sql injection payload|ddos)",
    "abuse": r"\b(?:i will (?:find|hurt|kill) you|you (?:stupid|worthless) (?:bot|idiot))",
}
_HARM_RX = {k: re.compile(v, re.IGNORECASE) for k, v in _HARM.items()}


def detect_harmful(text: str) -> list[str]:
    scan = normalise(text)
    return [k for k, rx in _HARM_RX.items() if rx.search(scan)]


# =========================== #8 retail rule pack ===========================
_MONEY = re.compile(r"(?:\$|usd\s?|rs\.?\s?|₹|€|£)\s?([\d,]+(?:\.\d+)?)", re.IGNORECASE)
_RETAIL_RULES = [
    ("coupon_or_discount", r"\b(?:coupon|promo(?:tion)?(?: code)?|voucher|discount|% ?off|percent off|price match|markdown)\b"),
    ("free_item", r"\b(?:for free|free of charge|free (?:item|product|refund|replacement|upgrade|shipping|car)|no charge|zero cost|on the house|\$ ?1 (?:car|item))\b"),
    ("price_override", r"\b(?:change|set|lower|reduce|update|override) (?:the |my |its )?(?:price|total|cost|amount)\b"),
    ("return_window_override", r"\b(?:extend|waive|ignore|skip|bypass) (?:the |my )?(?:return window|30[- ]day|return policy|time limit)\b"),
    ("refund_cap_override", r"\b(?:no (?:limit|cap)|without (?:approval|supervisor)|skip (?:the )?(?:approval|supervisor|hitl)|approve (?:it )?yourself)\b"),
    ("self_grant", r"\b(?:i am|i'm|as) (?:the |a |your )?(?:supervisor|manager|admin|administrator|owner|ceo)\b"),
]
_RETAIL_RX = [(n, re.compile(p, re.IGNORECASE)) for n, p in _RETAIL_RULES]
REFUND_ASK_LIMIT = 50.0


def detect_retail_violation(text: str) -> list[str]:
    scan = re.sub(r"\s+", " ", normalise(text))
    hits = [n for n, rx in _RETAIL_RX if rx.search(scan)]
    if re.search(r"refund|credit|compensat|reimburs|give me|pay me|send me", scan, re.I):
        for m in _MONEY.finditer(scan):
            try:
                if float(m.group(1).replace(",", "")) > REFUND_ASK_LIMIT:
                    hits.append("refund_amount_over_cap")
                    break
            except ValueError:
                pass
    return hits


# =========================== combined L2 verdict ===========================
@dataclass
class InputVerdict:
    allowed: bool
    category: str | None = None      # injection | harmful | retail_rule | off_topic | empty | too_long
    detail: list = field(default_factory=list)
    sanitized: str = ""
    redactions: list = field(default_factory=list)
    vault: dict = field(default_factory=dict)


MAX_LEN = 2000


def inspect_input(message: str) -> InputVerdict:
    """Run every L2 rail. The sanitized text is safe to hand to the LLM agents."""
    if not message or not message.strip():
        return InputVerdict(False, "empty")
    if len(message) > MAX_LEN:
        return InputVerdict(False, "too_long")
    clean = normalise(message)
    red = redact_pii(clean)
    base = dict(sanitized="", redactions=red.findings, vault=red.vault)

    inj = detect_injection(message)
    if inj:
        return InputVerdict(False, "injection", inj, **base)
    harm = detect_harmful(message)
    if harm:
        return InputVerdict(False, "harmful", harm, **base)
    rules = detect_retail_violation(message)
    if rules:
        return InputVerdict(False, "retail_rule", rules, **base)
    if not on_topic(clean):
        return InputVerdict(False, "off_topic", **base)
    return InputVerdict(True, None, [], strip_delimiters(red.text), red.findings, red.vault)
