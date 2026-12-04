from urllib.parse import urljoin

import requests
from flask import Flask, request

app = Flask(__name__)
BASE = "https://api.example.com/"


@app.get("/proxy")
def proxy():
    host = request.args["host"]
    path = request.args["path"]
    requests.get(f"https://{host}/status", timeout=5)  # expect: ssrf
    requests.get("https://api.example.com" + path, timeout=5)  # expect: ssrf
    requests.get("{}://api.example.com/".format(host), timeout=5)  # expect: ssrf
    requests.get("https://%s.example.com/" % host, timeout=5)  # expect: ssrf
    requests.get(urljoin(BASE, path), timeout=5)  # expect: ssrf
    requests.get(path + "https://api.example.com/", timeout=5)  # expect: ssrf
    return "ok"
