from urllib.parse import urlparse

from flask import Flask, abort, redirect, request

app = Flask(__name__)
ALLOWED = {"example.com"}


@app.get("/go")
def go():
    target = request.args.get("next", "/")
    parts = urlparse(target)
    target = request.args.get("other", "/")
    if parts.netloc not in ALLOWED:
        abort(400)
    return redirect(target)  # expect: redirect
