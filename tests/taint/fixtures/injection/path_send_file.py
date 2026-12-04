from flask import send_file
from flask import Flask, request

app = Flask(__name__)


@app.get("/download")
def download():
    return send_file("/srv/files/" + request.args["f"])  # expect: path
