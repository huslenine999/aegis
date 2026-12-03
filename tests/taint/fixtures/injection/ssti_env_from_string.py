from jinja2 import Environment
from flask import Flask, request

app = Flask(__name__)

env = Environment()


@app.post("/render")
def render():
    source = request.form["tpl"]
    local_env = Environment(autoescape=True)
    return local_env.from_string(source).render()  # expect: ssti
