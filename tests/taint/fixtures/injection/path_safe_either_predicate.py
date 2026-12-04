from flask import Flask, abort, request

app = Flask(__name__)
KNOWN = {"readme-1.txt", "license.txt"}


@app.get("/doc")
def doc():
    name = request.args.get("name", "")
    if not (name.isalnum() or name in KNOWN):
        abort(400)
    with open("/srv/files/" + name) as handle:
        handle.read()
    return "ok"
