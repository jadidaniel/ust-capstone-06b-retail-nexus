"""IntentRouterAgent: classify a customer message (deterministic, <1 ms)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Intent(str, Enum):
    WISMO = "WISMO"
    RETURN = "RETURN"
    INVENTORY = "INVENTORY"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


@dataclass(frozen=True)
class IntentResult:
    intent: Intent
    order_id: str | None = None


_ORDER_RE = re.compile(r"\bORD-\d{4}\b", re.I)
_RETURN = re.compile(r"\b(return|refund|money back|exchange|send (it )?back|cancel)\w*", re.I)
_INVENTORY = re.compile(r"\b(in stock|out of stock|stock|availab\w+|restock\w*|alternative\w*)\b", re.I)
_WISMO = re.compile(
    r"\b(where|track\w*|status|deliver\w*|ship\w*|arriv\w*|eta|late|delay\w*|when|order)\b", re.I
)


def classify(message: str) -> IntentResult:
    m = _ORDER_RE.search(message)
    order_id = m.group().upper() if m else None
    if _RETURN.search(message):
        intent = Intent.RETURN
    elif _INVENTORY.search(message):
        intent = Intent.INVENTORY
    elif _WISMO.search(message) or order_id:
        intent = Intent.WISMO
    else:
        intent = Intent.OUT_OF_SCOPE
    return IntentResult(intent, order_id)
