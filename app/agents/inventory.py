"""InventoryAgent: stock labels and in-stock alternatives (customer-safe: no raw counts)."""
from __future__ import annotations

from app.db import OrderStore

_CATEGORIES = [
    ("display & video", ("monitor", "webcam")),
    ("audio", ("headphone", "speaker")),
    ("input devices", ("mouse", "keyboard")),
    ("cables", ("cable",)),
    ("protection", ("case", "protector")),
    ("power", ("charger",)),
    ("desk & seating", ("stand", "chair", "lamp")),
    ("wearables", ("watch",)),
]
LOW_STOCK = 10


def category_of(item: str) -> str | None:
    low = item.lower()
    for cat, words in _CATEGORIES:
        if any(w in low for w in words):
            return cat
    return None


def stock_label(stock: int) -> str:
    return "out of stock" if stock <= 0 else "low stock" if stock <= LOW_STOCK else "in stock"


def find_item(store: OrderStore, message: str) -> tuple[str, int] | None:
    low = message.lower()
    for item, stock in store.catalogue():
        if item.lower() in low:
            return item, stock
    return None


def alternatives(store: OrderStore, item: str, limit: int = 2) -> list[str]:
    cat = category_of(item)
    if cat is None:
        return []
    return [
        f"{name} ({stock_label(stock)})"
        for name, stock in store.catalogue()
        if name != item and stock > 0 and category_of(name) == cat
    ][:limit]
