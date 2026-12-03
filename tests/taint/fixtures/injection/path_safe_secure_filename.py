import os

from werkzeug.utils import secure_filename
from flask import Flask, request

app = Flask(__name__)


@app.get("/file")
def read_file():
    name = secure_filename(request.args["name"])
    with open(os.path.join("/srv/files", name)) as handle:
        return handle.read()
