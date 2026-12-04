from flask import Flask
from lxml import etree

app = Flask(__name__)
PARSER = etree.XMLParser(resolve_entities=True)


@app.get("/config")
def config():
    etree.parse("settings.xml", PARSER)
    return "ok"
