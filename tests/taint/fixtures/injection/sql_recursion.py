import sqlite3
from flask import Flask, request

app = Flask(__name__)


def walk(conn: sqlite3.Connection, query, depth):
    if depth == 0:
        return conn.execute(query)  # expect: sql.dbapi
    return walk(conn, query + " OR 1=1", depth - 1)


def ping(value, n):
    return value if n <= 0 else pong(value, n - 1)


def pong(value, n):
    return ping(value + "!", n)


@app.get("/t")
def search():
    conn = sqlite3.connect("t.db")
    term = ping(request.args["q"], 3)
    return {"rows": walk(conn, "SELECT * FROM t WHERE v = '" + term + "'", 2).fetchall()}
