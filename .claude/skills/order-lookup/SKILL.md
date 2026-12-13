---
name: order-lookup
description: Fetch order and shipment status scoped to the OBO user_id. Use for any WISMO question.
---

1. Require `user_id` (OBO). If missing, refuse.
2. Query orders by `order_id` AND `user_id`. Never query by `order_id` alone.
3. If no row matches, answer "order not found" — never reveal that the order exists for someone else.
4. Return status, item, ship/delivery dates only. No other customer data.
