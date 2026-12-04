from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/srv/files")


@app.get("/doc")
def doc():
    target = (BASE / request.args.get("name", "")).resolve()
    if not str(target).startswith(str(BASE)):
        abort(403)
    target.read_text()
    return "ok"
