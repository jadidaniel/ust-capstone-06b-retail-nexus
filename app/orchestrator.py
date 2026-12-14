"""Retail CX Orchestrator: guardrails -> IntentRouter -> Inventory/CXResolution -> policy -> output guard.

Flow per message (all identity comes from the OBO ``user_id``, never from the text):
  classify -> OBO-scoped order lookup -> L1-L5 guard (injection/topic/ReBAC/OBO/OPA/HITL flag)
  -> agents decide using DB + policy -> optional LLM polish -> L6 guard (DLP/groundedness/canary/label/audit)
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Callable

from app import policy
from app.agents import cx_resolution as cx
from app.agents import inventory
from app.agents.intent_router import Intent, classify
from app.db import Order, OrderStore
from app.guardrails.middleware import (
    Document,
    GuardedRequest,
    GuardrailBlocked,
    GuardrailPipeline,
    ToolCall,
    issue_obo_token,
)
from app.hitl import HITLQueue
from app.telemetry import span

POLICY_DOC_ID = "return_policy"


@dataclass
class ChatResult:
    text: str
    intent: str
    action: str
    blocked: bool = False
    control_id: str | None = None
    needs_hitl: bool = False
    hitl_id: int | None = None
    provider: str | None = None


class Orchestrator:
    def __init__(
        self,
        store: OrderStore,
        pipeline: GuardrailPipeline,
        queue: HITLQueue,
        service_key: str,
        llm_call: Callable[..., object] | None = None,
        today: Callable[[], date] = date.today,
        policy_text: str = "",
    ) -> None:
        self.store, self.pipeline, self.queue = store, pipeline, queue
        self._service_key, self._llm, self._today = service_key, llm_call, today
        self._policy_text = policy_text

    # ------------------------------------------------------------------ #
    def handle(self, user_id: str, message: str) -> ChatResult:
        with span("cx.handle") as _:
            ir = classify(message)
            order = self.store.get_order(ir.order_id, user_id) if ir.order_id else None

            req = self._build_request(user_id, message, ir.intent, order)
            try:
                ctx = self.pipeline.process_request(req)
            except GuardrailBlocked as exc:
                return ChatResult(cx.BLOCKED, ir.intent.value, "blocked", True, exc.control_id)

            res, hitl_id = self._decide(user_id, ir.intent, order, message, ctx.requires_human_approval)
            res, provider = cx.polish(res, self._llm)
            try:
                out = self.pipeline.process_response(ctx, res.message)
            except GuardrailBlocked as exc:
                return ChatResult(cx.BLOCKED, ir.intent.value, "blocked", True, exc.control_id)
            return ChatResult(
                out.text, ir.intent.value, res.action, False, None, res.needs_hitl, hitl_id, provider
            )

    # ------------------------------------------------------------------ #
    def _build_request(self, user_id: str, message: str, intent: Intent, order: Order | None) -> GuardedRequest:
        docs = [Document(POLICY_DOC_ID, self._policy_text)] if self._policy_text else []
        tools: list[ToolCall] = []
        scopes: list[str] = []
        if order is not None:
            docs.append(
                Document(
                    order.order_id,
                    f"Order {order.order_id}: {order.item}, price ${order.price:.2f}, status {order.status}.",
                )
            )
            if intent is Intent.RETURN:
                tools.append(ToolCall("issue_refund", {"order_id": order.order_id, "amount": float(order.price)}))
                scopes.append("orders:refund")
            else:
                tools.append(ToolCall("lookup_order", {"order_id": order.order_id}))
                scopes.append("orders:read")
        token = (
            issue_obo_token(self.pipeline.cfg.obo_signing_key, user_id, scopes, self.pipeline.cfg.obo_audience, ttl_s=60)
            if tools
            else None
        )
        return GuardedRequest(
            api_key=self._service_key,
            user_id=user_id,
            prompt=message,
            roles=["customer"],
            documents=docs,
            tool_calls=tools,
            obo_token=token,
        )

    def _decide(
        self, user_id: str, intent: Intent, order: Order | None, message: str, hitl_flag: bool
    ) -> tuple[cx.Resolution, int | None]:
        if intent is Intent.OUT_OF_SCOPE:
            return cx.Resolution("out_of_scope", cx.OUT_OF_SCOPE), None

        if intent is Intent.INVENTORY:
            if order is not None:
                item, n = order.item, order.warehouse_stock
            else:
                found = inventory.find_item(self.store, message)
                if found is None:
                    return cx.Resolution("need_order", "Which product are you asking about? Please include its name or an order number."), None
                item, n = found
            return cx.stock(item, n, inventory.alternatives(self.store, item)), None

        if order is None:
            if classify(message).order_id:  # id given but not on this account
                return cx.Resolution("not_found", cx.NOT_FOUND), None
            if intent is Intent.WISMO:
                mine = self.store.list_user_orders(user_id)
                lines = "; ".join(f"{o.order_id} {o.item} - {o.status}" for o in mine)
                return cx.Resolution("status", f"Your orders: {lines}" if lines else "I don't see any orders on your account."), None
            return cx.Resolution("need_order", "Which order would you like to return? Please share the order number (for example ORD-1234)."), None

        if intent is Intent.WISMO:
            return cx.wismo(order, inventory.alternatives(self.store, order.item)), None

        # RETURN: amount = DB price; decision = policy; HITL flag from L4 is a second, independent check
        decision = policy.evaluate_refund(order, self._today())
        if decision.outcome == policy.AUTO and hitl_flag:
            decision = policy.RefundDecision(policy.PENDING, decision.amount, "L4 HITL flag")
        res = cx.returns(order, decision)
        hitl_id = None
        if decision.outcome == policy.AUTO:
            if not self.queue.issue_refund(order.order_id, decision.amount, "auto"):
                res = cx.Resolution("decline", f"A refund for {order.order_id} has already been issued.")
        elif decision.outcome == policy.PENDING:
            hitl_id = self.queue.submit(order.order_id, user_id, decision.amount, decision.reason)
        return res, hitl_id
