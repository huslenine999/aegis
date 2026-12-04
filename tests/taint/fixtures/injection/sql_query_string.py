import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/raw")
def raw():
    text = request.query_string.decode()
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM log WHERE q = '" + text + "'")  # expect: sql.dbapi
    return "ok"
