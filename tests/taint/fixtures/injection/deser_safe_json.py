import json
from flask import Flask, request

app = Flask(__name__)


@app.post("/data")
def data():
    return {"value": json.loads(request.data)}
