import importlib
from flask import Flask, request

app = Flask(__name__)


@app.get("/plugin")
def plugin():
    module = importlib.import_module(request.args["name"])  # expect: code.import
    return module.__name__  # expect: xss medium
