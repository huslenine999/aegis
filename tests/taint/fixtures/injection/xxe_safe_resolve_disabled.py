from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.post("/doc")
def doc():
    etree.fromstring(request.data, etree.XMLParser(resolve_entities=False))
    return "ok"
