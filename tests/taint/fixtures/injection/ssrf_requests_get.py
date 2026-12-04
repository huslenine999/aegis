import requests
from flask import Flask, request

app = Flask(__name__)


@app.get("/fetch")
def fetch():
    url = request.args["url"]
    return requests.get(url, timeout=5).text  # expect: ssrf
