from flask import redirect
from flask import Flask, request

app = Flask(__name__)


@app.get("/back")
def back():
    target = request.args.get("next", "/")
    if target == "/home":
        return redirect(target)
    return redirect("/")
