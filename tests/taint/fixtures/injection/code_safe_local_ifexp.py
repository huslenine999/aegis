from flask import Flask, request

app = Flask(__name__)


@app.get("/calc")
def calc():
    level = 2
    expr = "1 + 1" if level < 5 else request.args["e"]
    return str(eval(expr))
