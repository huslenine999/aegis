import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/col")
def col():
    choices = "xyz"
    pick = choices[2]
    match pick:
        case "x" | "y":
            column = request.args["c"]
        case _:
            column = "name"
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT {column} FROM people")
    return "ok"
