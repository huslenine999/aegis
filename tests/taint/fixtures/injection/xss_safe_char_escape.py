from flask import Flask, request

app = Flask(__name__)


def html_text(value):
    out = ""
    for ch in value:
        if ch.isalnum() or ch in " .,-":
            out += ch
        else:
            out += "&#" + str(ord(ch)) + ";"
    return out


@app.get("/hello")
def hello():
    page = "<p>" + html_text(request.args.get("name", "")) + "</p>"
    return page
