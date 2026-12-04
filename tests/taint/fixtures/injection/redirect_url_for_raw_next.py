from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.post("/login")
def login():
    target = request.args.get("next")
    if not target:
        return redirect(url_for("index", next=target))
    return redirect(target)  # expect: redirect
