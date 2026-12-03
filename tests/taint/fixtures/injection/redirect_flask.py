from flask import redirect
from flask import Flask, request

app = Flask(__name__)


@app.get("/login/done")
def done():
    return redirect(request.args.get("next", "/"))  # expect: redirect
