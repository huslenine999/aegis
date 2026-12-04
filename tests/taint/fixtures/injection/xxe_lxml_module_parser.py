from flask import Flask, request
from lxml import etree

app = Flask(__name__)
UNSAFE = etree.XMLParser(resolve_entities=True)


@app.post("/doc")
def doc():
    etree.XML(request.data, UNSAFE)  # expect: xxe
    return "ok"
