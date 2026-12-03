import os
from flask import Flask

app = Flask(__name__)


@app.get("/whois/<domain>")
def whois(domain):
    return os.popen("whois " + domain).read()  # expect: cmd
