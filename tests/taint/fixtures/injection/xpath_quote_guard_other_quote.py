from flask import Flask, abort, request
from lxml import etree

app = Flask(__name__)


@app.get("/user")
def user():
    name = request.args.get("name", "")
    if "'" in name:
        abort(400)
    etree.parse("staff.xml").xpath(f'//user[@name="{name}"]')  # expect: xpath
    return "ok"
