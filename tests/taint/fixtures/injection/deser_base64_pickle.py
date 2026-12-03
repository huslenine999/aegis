import base64
import pickle
from flask import Flask, request

app = Flask(__name__)


@app.get("/session")
def session():
    token = request.cookies.get("session", "")
    state = pickle.loads(base64.b64decode(token))  # expect: deser
    return {"user": state.get("user")}
