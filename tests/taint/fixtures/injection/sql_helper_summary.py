import sqlite3
from flask import Flask, request

app = Flask(__name__)


def run_query(conn: sqlite3.Connection, value):
    sql = "SELECT * FROM t WHERE v = '" + value + "'"
    return conn.cursor().execute(sql)  # expect: sql.dbapi


def read_param():
    return request.args.get("v", "")


@app.get("/t")
def table():
    conn = sqlite3.connect("t.db")
    return {"rows": run_query(conn, read_param()).fetchall()}
