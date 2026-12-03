import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.get("/version")
def version():
    tool = request.args["tool"]
    return subprocess.check_output([tool, "--version"])  # expect: cmd
