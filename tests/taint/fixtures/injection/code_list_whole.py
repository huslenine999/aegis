from flask import Flask, request

app = Flask(__name__)


@app.get("/batch")
def batch():
    queue = []
    queue.append(request.args["e"])
    for item in queue:
        eval(item)  # expect: code
    return "ok"
