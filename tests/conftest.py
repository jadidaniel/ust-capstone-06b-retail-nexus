import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


@pytest.fixture(autouse=True)
def fresh_env(tmp_path, monkeypatch):
    import seed_db
    from app import audit, config, hitl
    from app.agents import order_tools

    db = tmp_path / "orders.db"
    monkeypatch.setattr(seed_db, "DB", db)
    seed_db.main()
    for mod in (config, order_tools):
        monkeypatch.setattr(mod, "ORDERS_DB", db)
    monkeypatch.setattr(hitl, "HITL_DB", tmp_path / "hitl.db")
    monkeypatch.setattr(audit, "AUDIT_LOG", tmp_path / "audit.jsonl")
