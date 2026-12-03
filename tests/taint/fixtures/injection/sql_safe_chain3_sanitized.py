import sqlite3
from flask import Flask, request

app = Flask(__name__)


def level3(term):
    return int(term)


def level2(term):
    return level3(term)


def level1(term):
    return level2(term)


@app.get("/t")
def search():
    conn = sqlite3.connect("t.db")
    return {"rows": conn.execute("SELECT * FROM t WHERE id = %d" % level1(request.args["id"])).fetchall()}
