import os

import mylib
from flask import Flask, request

app = Flask(__name__)


@app.get("/run")
def run():
    command = mylib.normalize(request.args["c"])
    os.system(command)  # expect: cmd medium
    return "ok"
