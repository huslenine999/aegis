import base64
import pickle
from flask import Flask, abort, request

app = Flask(__name__)

TRUSTED = ("gASVAAAAAAAAAACMAy4=",)


@app.get("/state")
def state():
    token = request.args["t"]
    if token not in TRUSTED:
        abort(403)
    return {"state": repr(pickle.loads(base64.b64decode(token)))}
