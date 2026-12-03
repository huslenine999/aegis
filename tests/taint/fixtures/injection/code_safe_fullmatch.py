import re
from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/calc")
def calc():
    number = request.args.get("n", "")
    if not re.fullmatch(r"[0-9]+", number):
        abort(400)
    return str(eval(number + " * 2"))
