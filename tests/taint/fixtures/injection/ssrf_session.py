import requests
from flask import Flask, request

app = Flask(__name__)


@app.post("/webhook")
def webhook():
    payload = request.get_json()
    session = requests.Session()
    session.post(payload["callback"], json={"ok": True}, timeout=5)  # expect: ssrf
    return "ok"
