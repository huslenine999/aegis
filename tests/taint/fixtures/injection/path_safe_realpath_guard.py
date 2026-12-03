import os
from flask import Flask, abort, request

app = Flask(__name__)

BASE = "/srv/files"


@app.get("/file")
def read_file():
    real = os.path.realpath(os.path.join(BASE, request.args["name"]))
    if not real.startswith(BASE + os.sep):
        abort(403)
    with open(real) as handle:
        return handle.read()
