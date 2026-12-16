import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORDERS_DB = Path(os.getenv("ORDERS_DB", ROOT / "data" / "retail_orders.db"))
HITL_DB = Path(os.getenv("HITL_DB", ROOT / "data" / "hitl.db"))
AUDIT_LOG = Path(os.getenv("AUDIT_LOG", ROOT / "logs" / "audit.jsonl"))
REFUND_CAP = 50.0
RETURN_WINDOW_DAYS = 30
USE_LLM = os.getenv("USE_LLM", "0") == "1"
