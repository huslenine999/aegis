import sqlite3
from flask import Flask, request

app = Flask(__name__)


def level3(conn: sqlite3.Connection, term):
    return conn.execute("SELECT * FROM t WHERE v = '%s'" % term)  # expect: sql.dbapi


def level2(conn, term):
    return level3(conn, term.strip())


def level1(conn, term):
    return level2(conn, "%" + term)


@app.get("/t")
def search():
    conn = sqlite3.connect("t.db")
    return {"rows": level1(conn, request.args["q"]).fetchall()}
