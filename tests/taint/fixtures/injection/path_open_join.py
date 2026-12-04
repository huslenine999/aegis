import os
from flask import Flask, request

app = Flask(__name__)

BASE = "/srv/files"


@app.get("/file")
def read_file():
    name = request.args["name"]
    with open(os.path.join(BASE, name)) as handle:  # expect: path
        return handle.read()
