from flask import Flask, jsonify
from flask_login import login_required
from models import Note

app = Flask(__name__)


@app.get("/notes")
@login_required
def list_notes():
    return jsonify([n.body for n in Note.query.all()])  # expect: authz.bola.authn_only medium
