import requests
from flask import Flask, request

app = Flask(__name__)
BASE = "https://api.example.com/v1/"


@app.post("/lookup")
def lookup():
    q = request.args["q"]
    lang = request.args["lang"]
    requests.get(f"https://api.example.com/search?q={q}", timeout=5)
    requests.get("https://api.example.com:8443/items/" + q, timeout=5)
    requests.get(BASE + q, timeout=5)
    requests.post("https://api.example.com" "/translate?from={}&to={}".format(lang, q), timeout=5)
    requests.get("http://api.example.com/users/%s" % q, timeout=5)
    requests.get("https://api.example.com/x/%s/%s" % (q, lang), timeout=5)
    return "ok"
