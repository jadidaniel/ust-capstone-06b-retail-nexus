from datetime import date
from pathlib import Path

import duckdb
import pytest

ROOT = Path(__file__).resolve().parents[1]
TODAY = date(2026, 12, 14)


@pytest.fixture(scope="session")
def db_path(tmp_path_factory):
    """Build the order DB from the committed CSV so tests don't depend on the binary file."""
    path = tmp_path_factory.mktemp("db") / "orders.db"
    con = duckdb.connect(str(path))
    con.execute(
        f"""CREATE TABLE orders AS SELECT order_id, user_id, item, CAST(price AS DECIMAL(8,2)) price,
        status, CAST(warehouse_stock AS INTEGER) warehouse_stock, CAST(delivered_on AS DATE) delivered_on
        FROM read_csv_auto('{(ROOT / "data" / "retail_orders.csv").as_posix()}')"""
    )
    con.close()
    return str(path)


@pytest.fixture
def orch(db_path):
    from app.factory import build_orchestrator

    return build_orchestrator(db_path=db_path, hitl_path=":memory:", today=lambda: TODAY, rate_limit_per_min=10_000)
