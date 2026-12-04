import lxml.etree
from flask import Flask, request

app = Flask(__name__)


@app.get("/user")
def user():
    uid = request.args.get("id", "")
    finder = lxml.etree.XPath("//user[@id='" + uid + "']")  # expect: xpath
    finder(lxml.etree.parse("staff.xml"))
    return "ok"
