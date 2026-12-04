from urllib.parse import urlparse

from flask import redirect
from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED_HOSTS = {"", "example.com"}


@app.get("/login/done")
def done():
    target = request.args.get("next", "/")
    if urlparse(target).netloc not in ALLOWED_HOSTS:
        abort(400)
    return redirect(target)
