from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/doc")
def doc():
    name = request.args.get("name", "")
    if "../.." in name:
        abort(400)
    with open("/srv/files/" + name) as handle:  # expect: path
        handle.read()
    return "ok"
