import yaml
from flask import Flask, request

app = Flask(__name__)


@app.post("/config")
def config():
    first = yaml.safe_load(request.data)
    second = yaml.load(request.data, Loader=yaml.SafeLoader)
    return {"a": first, "b": second}
