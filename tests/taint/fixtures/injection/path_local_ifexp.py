from flask import Flask, request

app = Flask(__name__)


@app.get("/read")
def read():
    size = 9
    name = "default.txt" if size > 10 else request.args["f"]
    with open(name) as handle:  # expect: path
        handle.read()
    return "ok"
