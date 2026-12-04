import configparser
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/rows")
def rows():
    config = configparser.ConfigParser()
    config.add_section("q")
    config.set("q", "user", request.args.get("u", ""))
    config.set("q", "table", "accounts")
    table = config.get("q", "table")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM {table}")
    return "ok"
