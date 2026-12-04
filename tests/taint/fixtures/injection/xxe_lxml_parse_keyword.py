import io

from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.post("/doc")
def doc():
    stream = io.BytesIO(request.get_data())
    etree.parse(stream, parser=etree.XMLParser(resolve_entities=True, no_network=False))  # expect: xxe medium
    return "ok"
