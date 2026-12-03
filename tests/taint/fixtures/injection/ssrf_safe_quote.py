from urllib.parse import quote

import requests
from flask import Flask, request

app = Flask(__name__)


@app.get("/item")
def item():
    name = quote(request.args["name"], safe="")
    return requests.get("https://api.example.com/items/" + name, timeout=5).text
