from flask import Flask, request

app = Flask(__name__)


@app.get("/echo")
def echo():
    return {"echo": request.args.get("q", "")}
