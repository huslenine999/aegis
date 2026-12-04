import os
from flask import Flask, abort, request

app = Flask(__name__)
BASE = "/srv/files"


@app.get("/doc")
def doc():
    name = request.args.get("name", "")
    if ".." in name:
        abort(400)
    with open(os.path.join(BASE, name)) as handle:  # expect: path
        handle.read()
    return "ok"
