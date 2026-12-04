from flask import Flask, abort, request

app = Flask(__name__)
EXPORTS = {"daily": "daily.csv"}


@app.get("/export")
def export():
    name = request.args.get("name", "")
    media_type = EXPORTS.get(name)
    for name in request.args.getlist("extra"):
        pass
    if not media_type:
        abort(404)
    return open("/srv/exports/" + name).read()  # expect: path
