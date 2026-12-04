import configparser
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/rows")
def rows():
    config = configparser.ConfigParser()
    config.add_section("q")
    config.set("q", "user", request.args.get("u", ""))
    user = config.get("q", "user")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM accounts WHERE name = '{user}'")  # expect: sql.dbapi
    return "ok"
