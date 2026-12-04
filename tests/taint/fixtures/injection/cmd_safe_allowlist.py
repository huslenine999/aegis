import os
from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED_HOSTS = {"10.0.0.1", "10.0.0.2"}


@app.get("/ping")
def ping():
    host = request.args.get("host", "")
    if host not in ALLOWED_HOSTS:
        abort(403)
    os.system("ping -c 1 " + host)
    return "ok"
