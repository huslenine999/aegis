from django.http import HttpResponseRedirect
from flask import Flask, request

app = Flask(__name__)


@app.get("/out")
def out():
    target = request.values["to"]
    return HttpResponseRedirect(target)  # expect: redirect
