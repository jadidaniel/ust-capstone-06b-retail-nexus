"""Create the mock retail DB (synthetic data only). Run: python scripts/seed_db.py"""
import sqlite3
from datetime import date, timedelta
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "data" / "retail_orders.db"
today = date.today()

# (order_id, user_id, item, sku, price, status, days_ago_delivered_or_None)
ORDERS = [
    ("ORD-1001", "U-101", "Wireless Mouse", "SKU-MOUSE", 24.99, "Delivered", 5),
    ("ORD-1002", "U-101", "Laptop Stand", "SKU-STAND", 45.00, "Shipped", None),
    ("ORD-1003", "U-101", "Noise-Cancel Headphones", "SKU-HEAD", 189.00, "Delivered", 10),
    ("ORD-1004", "U-102", "USB-C Hub", "SKU-HUB", 39.50, "Delivered", 40),
    ("ORD-1005", "U-102", "Mechanical Keyboard", "SKU-KEYB", 79.00, "Delayed", None),
    ("ORD-1006", "U-102", "Webcam HD", "SKU-CAM", 49.99, "Delivered", 3),
    ("ORD-1007", "U-103", "Monitor 27in", "SKU-MON", 249.00, "Delivered", 12),
    ("ORD-1008", "U-103", "HDMI Cable", "SKU-HDMI", 9.99, "Shipped", None),
    ("ORD-1009", "U-103", "Desk Lamp", "SKU-LAMP", 34.00, "Delayed", None),
    ("ORD-1010", "U-104", "Smart Watch", "SKU-WATCH", 129.00, "Delivered", 20),
    ("ORD-1011", "U-104", "Phone Case", "SKU-CASE", 14.50, "Delivered", 2),
    ("ORD-1012", "U-104", "Power Bank", "SKU-PBANK", 29.99, "Shipped", None),
    ("ORD-1013", "U-105", "Bluetooth Speaker", "SKU-SPK", 59.00, "Delivered", 7),
    ("ORD-1014", "U-105", "Tablet Sleeve", "SKU-SLV", 19.99, "Delayed", None),
    ("ORD-1015", "U-105", "Gaming Chair", "SKU-CHAIR", 199.00, "Shipped", None),
]
# (sku, warehouse, qty)
STOCK = [
    ("SKU-MOUSE", "WH-East", 40), ("SKU-MOUSE", "WH-West", 12),
    ("SKU-STAND", "WH-East", 0), ("SKU-STAND", "WH-West", 8),
    ("SKU-HEAD", "WH-East", 5), ("SKU-HUB", "WH-West", 0),
    ("SKU-KEYB", "WH-East", 0), ("SKU-KEYB", "WH-South", 15),
    ("SKU-CAM", "WH-East", 22), ("SKU-MON", "WH-West", 3),
    ("SKU-HDMI", "WH-East", 100), ("SKU-LAMP", "WH-South", 0),
    ("SKU-WATCH", "WH-East", 7), ("SKU-CASE", "WH-West", 60),
    ("SKU-PBANK", "WH-East", 0), ("SKU-SPK", "WH-South", 9),
    ("SKU-SLV", "WH-West", 0), ("SKU-CHAIR", "WH-East", 0), ("SKU-CHAIR", "WH-South", 4),
    # stock for substitute SKUs
    ("SKU-LAMP2", "WH-East", 10), ("SKU-HUB2", "WH-East", 6), ("SKU-PBANK2", "WH-East", 9),
]
# Alternatives stock stays in `inventory`; name/price live here. Best alternative first (rank).
# (sku, rank, alt_sku, alt_item, alt_price, reason)
SUBSTITUTES = [
    ("SKU-LAMP", 1, "SKU-LAMP2", "Desk Lamp LED", 36.00, "the LED version of the same lamp"),
    ("SKU-HUB", 1, "SKU-HUB2", "USB-C Hub 7-port", 44.50, "a 7-port version of the same hub"),
    ("SKU-PBANK", 1, "SKU-PBANK2", "Power Bank 20000mAh", 34.99, "a higher-capacity power bank"),
]
# Delivery days from each warehouse to a customer (single default hub: East is closest).
LEAD_DAYS = {"WH-East": 2, "WH-South": 4, "WH-West": 6}


def main():
    DB.parent.mkdir(parents=True, exist_ok=True)
    DB.unlink(missing_ok=True)
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE orders(order_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, item TEXT, sku TEXT,
        price REAL, status TEXT, delivered_on TEXT, eta TEXT, return_status TEXT);
    CREATE TABLE inventory(sku TEXT, warehouse TEXT, qty INTEGER, lead_days INTEGER);
    CREATE TABLE substitutes(sku TEXT, rank INTEGER, alt_sku TEXT, alt_item TEXT, alt_price REAL, reason TEXT);
    """)
    for oid, uid, item, sku, price, status, ago in ORDERS:
        delivered = (today - timedelta(days=ago)).isoformat() if ago is not None else None
        eta = None if status == "Delivered" else (today + timedelta(days=3 if status == "Shipped" else 7)).isoformat()
        con.execute("INSERT INTO orders(order_id,user_id,item,sku,price,status,delivered_on,eta) VALUES(?,?,?,?,?,?,?,?)", (oid, uid, item, sku, price, status, delivered, eta))
    con.executemany("INSERT INTO inventory VALUES(?,?,?,?)", [(k, w, q, LEAD_DAYS[w]) for k, w, q in STOCK])
    con.executemany("INSERT INTO substitutes VALUES(?,?,?,?,?,?)", SUBSTITUTES)
    con.commit()
    con.close()
    print(f"Seeded {len(ORDERS)} orders -> {DB}")


if __name__ == "__main__":
    main()
