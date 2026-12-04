import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/probe")
def probe():
    name = request.args.get("name", "")
    found = os.path.exists(os.path.join("/srv", name))  # expect: path
    return "yes" if found else "no"
