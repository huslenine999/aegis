from sqlalchemy import create_engine, text
from flask import Flask, request

app = Flask(__name__)

engine = create_engine("sqlite://")


@app.get("/search")
def search():
    term = request.args["q"]
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT id FROM items WHERE title LIKE '%" + term + "%'"))  # expect: sql.sqlalchemy.text
    return {"ids": [r[0] for r in rows]}
