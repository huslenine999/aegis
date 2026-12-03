from app_db import get_db
from flask import Flask, request

app = Flask(__name__)


@app.get("/orders")
def orders():
    db = get_db()
    status = request.args.get("status")
    return {"rows": db.execute(f"SELECT * FROM orders WHERE status = '{status}'").fetchall()}  # expect: sql.dbapi medium
