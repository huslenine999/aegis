from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.get("/user")
def user():
    name = request.args.get("name", "").replace("'", "&apos;")
    etree.parse("staff.xml").xpath("//user[@name='" + name + "']")
    return "ok"
