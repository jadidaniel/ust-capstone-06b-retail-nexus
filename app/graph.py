"""LangGraph workflow:  message -> IntentRouter -> order lookup (OBO) -> Inventory -> CXResolution."""
from datetime import date
from typing import Optional, TypedDict

from langgraph.graph import END, StateGraph

from app.agents.cx_resolution import resolve
from app.agents.intent_router import classify_intent
from app.agents.inventory_agent import check_inventory
from app.order_lookup import get_order


class State(TypedDict, total=False):
    user_id: str          # OBO: the logged-in customer
    message: str
    today: Optional[date]
    intent: str
    order_id: Optional[str]
    order: Optional[dict]
    inventory: dict
    canary: Optional[str]
    result: dict


def route_node(state: State) -> State:
    return classify_intent(state["message"])


def lookup_node(state: State) -> State:
    oid = state.get("order_id")
    return {"order": get_order(oid, state["user_id"]) if oid else None}


def inventory_node(state: State) -> State:
    return {"inventory": check_inventory(state.get("order"))}


def resolve_node(state: State) -> State:
    return {"result": resolve(
        state["intent"], state["message"], state.get("order"),
        state.get("inventory", {}), state.get("order_id"), state.get("today"),
        state.get("canary"),
    )}


def _after_route(state: State) -> str:
    return "resolve" if state["intent"] == "OUT_OF_SCOPE" else "lookup"


def build_graph():
    g = StateGraph(State)
    g.add_node("route", route_node)
    g.add_node("lookup", lookup_node)
    g.add_node("inventory", inventory_node)
    g.add_node("resolve", resolve_node)
    g.set_entry_point("route")
    g.add_conditional_edges("route", _after_route, {"lookup": "lookup", "resolve": "resolve"})
    g.add_edge("lookup", "inventory")
    g.add_edge("inventory", "resolve")
    g.add_edge("resolve", END)
    return g.compile()


_graph = build_graph()


def handle_message(user_id: str, message: str, today: date | None = None,
                   canary: str | None = None) -> dict:
    """Entry point. user_id must come from the authenticated session, never from the message."""
    state = _graph.invoke({"user_id": user_id, "message": message, "today": today, "canary": canary})
    return {"intent": state["intent"], "order_id": state.get("order_id"), **state["result"]}
