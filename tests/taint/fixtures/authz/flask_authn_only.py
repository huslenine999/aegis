from flask import Flask, jsonify
from flask_login import login_required
from models import Note

app = Flask(__name__)


@app.get("/notes/<int:note_id>")
@login_required
def read_note(note_id):
    note = Note.query.filter_by(id=note_id).first_or_404()
    return jsonify(body=note.body)  # expect: authz.bola.authn_only medium
