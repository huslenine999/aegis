import codecs
from flask import Flask, request

app = Flask(__name__)


@app.get("/txt")
def txt():
    name = request.args.get("name", "")
    with codecs.open("/srv/" + name, "r", "utf-8") as handle:  # expect: path
        handle.read()
    return "ok"
