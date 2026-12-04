import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/ping")
def ping():
    label = "draft"
    label = "use the input"
    target = "localhost"
    if "output" in label:
        target = request.args["host"]
    os.system("ping -c 1 " + target)
    return "ok"
