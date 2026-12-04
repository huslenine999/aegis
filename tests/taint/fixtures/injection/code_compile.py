from flask import Flask, request

app = Flask(__name__)


@app.post("/compile")
def build():
    body = request.get_data(as_text=True)
    compile(body, "<user>", "exec")  # expect: code
    return "ok"
