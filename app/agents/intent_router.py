"""IntentRouterAgent: classify WISMO / RETURN / INVENTORY / OUT_OF_SCOPE."""
import re

from app.guardrails.input_rails import is_off_topic

ORDER_ID_RE = re.compile(r"\bORD-\d{4}\b", re.I)


def extract_order_id(text: str) -> str | None:
    m = ORDER_ID_RE.search(text)
    return m.group().upper() if m else None


def classify(text: str) -> str:
    t = text.lower()
    if is_off_topic(t):
        return "OUT_OF_SCOPE"
    if re.search(r"\b(return|refund|money back|send back|exchange)\b", t):
        return "RETURN"
    if re.search(r"\b(stock|available|availability|in stock|out of stock|alternative|substitut|warehouse)\b", t):
        return "INVENTORY"
    if re.search(r"\b(where|track|status|shipped|delivery|deliver|arrive|orders?|purchases?|bought|buy|late|delayed|eta)\b", t):
        return "WISMO"
    return "OUT_OF_SCOPE"
