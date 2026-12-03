from flask import redirect
from flask import Flask, request

app = Flask(__name__)
DESTINATIONS = {"home": "/", "settings": "/settings"}


@app.get("/go")
def go():
    return redirect(DESTINATIONS.get(request.args.get("to", ""), "/"))
