import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.post("/delete")
def delete():
    uid = request.form["id"]
    with sqlite3.connect("app.db") as conn:
        conn.execute("DELETE FROM users WHERE id = " + uid)  # expect: sql.dbapi
    return "", 204
