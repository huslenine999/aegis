from flask import render_template_string
from flask import Flask, abort, request

app = Flask(__name__)

GREETINGS = ["Hello", "Hi"]


@app.get("/hello")
def hello():
    greeting = request.args.get("g", "Hello")
    if greeting in GREETINGS:
        return render_template_string(greeting + " {{ name }}", name="you")
    abort(400)
