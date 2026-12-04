from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)


@app.get("/hello")
def hello():
    name = escape(request.args.get("name", ""))
    return f"<p>Hello {name}</p>"
