from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.post("/follow/<username>")
def follow(username):
    page = request.args.get("page", "")
    if not username:
        return redirect(url_for("index"))
    return redirect(url_for("user", username=username, page=page))
