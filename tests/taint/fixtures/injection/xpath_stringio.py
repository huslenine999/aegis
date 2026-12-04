import io

from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.get("/user")
def user():
    buffer = io.StringIO()
    buffer.write("//user[@name='")
    buffer.write(request.args.get("name", ""))
    buffer.write("']")
    root = etree.fromstring(b"<staff/>")
    root.xpath(buffer.getvalue())  # expect: xpath
    return "ok"
