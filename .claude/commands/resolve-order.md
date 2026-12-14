---
description: Investigate an order and draft a CX resolution
argument-hint: <order-id> <user-id>
---
Investigate order $ARGUMENTS and draft a CX resolution.

1. Use the `order-lookup` skill. The user_id must be the OBO user; if the order does not belong to that user, answer "order not found" and stop.
2. If an item is out of stock, delegate to the `inventory-agent` subagent for alternatives.
3. Delegate to the `cx-resolution-agent` subagent, which applies the `cx-recovery-offer` skill and `data/policies/return_policy.md`.
4. Never approve a refund over $50: set `supervisor_hitl` and mark it pending Supervisor review.
