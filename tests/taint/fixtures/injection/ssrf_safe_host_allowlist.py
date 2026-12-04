from urllib.parse import urlparse

import requests
from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED = {"api.example.com"}


@app.get("/fetch")
def fetch():
    url = request.args["url"]
    if urlparse(url).hostname not in ALLOWED:
        abort(400)
    return requests.get(url, timeout=5).text
