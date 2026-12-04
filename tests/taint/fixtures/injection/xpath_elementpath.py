import xml.etree.ElementTree as ET

import elementpath
from flask import Flask, request

app = Flask(__name__)


@app.get("/item")
def item():
    sku = request.args.get("sku", "")
    tree = ET.parse("stock.xml")
    elementpath.select(tree, f"//item[@sku='{sku}']")  # expect: xpath
    return "ok"
