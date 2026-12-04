from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
BASE = Path("/srv")


@app.get("/probe")
def probe():
    if (BASE / request.args.get("name", "")).exists():  # expect: path
        return "yes"
    return "no"
