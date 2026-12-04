from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.get("/user")
def user():
    root = etree.parse("staff.xml")
    root.xpath("//user[@name=$n]", n=request.args.get("name", ""))
    return "ok"
