import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/run")
def run():
    value = request.args.get("v", "")
    limit = 40
    if limit * 3 > 100:
        command = "uptime"
    else:
        command = value
    os.system(command)
    return "ok"
