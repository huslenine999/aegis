import sqlite3
from flask import Flask, request

app = Flask(__name__)


def read3():
    return request.args.get("q", "")


def read2():
    return read3().lower()


def read1():
    return "x" + read2()


@app.get("/t")
def search():
    conn = sqlite3.connect("t.db")
    return {"rows": conn.execute(f"SELECT * FROM t WHERE v = '{read1()}'").fetchall()}  # expect: sql.dbapi
