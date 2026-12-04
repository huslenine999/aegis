import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/svc")
def svc():
    parts = []
    parts.append(request.args.get("name", ""))
    parts.append("status")
    parts.pop(0)
    os.system("svc " + parts[0])
    return "ok"
