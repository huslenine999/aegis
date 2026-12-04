from flask import Flask, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


@app.get("/bold")
def bold():
    text = Markup(f"<b>{request.args.get('c', '')}</b>")  # expect: xss
    return render_template_string("{{ t }}", t=text)
