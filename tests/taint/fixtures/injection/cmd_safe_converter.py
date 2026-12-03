import os
from flask import Flask

app = Flask(__name__)


@app.get("/kill/<int:pid>")
def kill(pid):
    os.system(f"kill {pid}")
    return "ok"
