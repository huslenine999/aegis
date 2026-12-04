from urllib.parse import urlparse

import requests
from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED = {"api.example.com"}


@app.get("/fetch")
def fetch():
    url = request.args.get("url", "")
    parts = urlparse(url)
    if parts.netloc not in ALLOWED or parts.scheme != "https":
        abort(400)
    requests.get(url, timeout=5)
    return "ok"
