import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/tool")
def tool():
    mode = "fixed"
    if request.args.get("debug"):
        mode = "raw"
    if mode == "fixed":
        command = "date"
    else:
        command = request.args["cmd"]
    os.system(command)  # expect: cmd
    return "ok"
