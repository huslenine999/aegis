from flask import Flask, abort, request

app = Flask(__name__)
EXPORTS = {"daily": "daily.csv", "weekly": "weekly.csv"}


@app.get("/export")
def export():
    name = request.args.get("name", "")
    if name not in EXPORTS:
        abort(404)
    return open("/srv/exports/" + name).read()
