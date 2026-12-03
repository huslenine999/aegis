import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/user")
def user():
    uid = request.args.get("id", "")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE id = " + uid)  # expect: sql.dbapi
    if not uid.isdigit():
        abort(400)
    return {"row": cur.fetchone()}
