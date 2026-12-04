from flask import Flask, make_response, request

app = Flask(__name__)


@app.get("/title")
def title():
    q = request.args.get("q", "")
    return make_response("<h1>" + q + "</h1>")  # expect: xss
