from shop.models import User, engine
import sqlite3

from sqlalchemy import select
from sqlalchemy.orm import Session
from flask import Flask, request

app = Flask(__name__)



@app.get("/users")
def users():
    name = request.args.get("name", "")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    with Session(engine) as session:
        stmt = select(User).where(User.name == name)
        found = session.execute(stmt).scalars().all()
    return {"rows": cur.fetchall(), "orm": len(found)}
