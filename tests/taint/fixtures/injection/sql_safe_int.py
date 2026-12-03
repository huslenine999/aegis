import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/user")
def user():
    uid = int(request.args["id"])
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return {"row": cur.fetchone()}
