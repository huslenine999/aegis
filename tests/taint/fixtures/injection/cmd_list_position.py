import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/svc")
def svc():
    parts = []
    parts.append("status")
    parts.append(request.args.get("name", ""))
    os.system("svc " + parts[-1])  # expect: cmd
    return "ok"
