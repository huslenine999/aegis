from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.get("/user")
def user():
    name = request.args.get("name", "")
    root = etree.parse("staff.xml")
    root.xpath(f"//user[@name='{name}']")  # expect: xpath
    return "ok"
