from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.post("/doc")
def doc():
    parser = etree.XMLParser(resolve_entities=True)
    etree.fromstring(request.data, parser)  # expect: xxe
    return "ok"
