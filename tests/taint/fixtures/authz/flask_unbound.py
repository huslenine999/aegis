from flask import Flask, jsonify
from models import Note

app = Flask(__name__)


@app.get("/notes/<int:note_id>")
def read_note(note_id):
    note = Note.query.get(note_id)
    return jsonify(body=note.body)  # expect: authz.bola.unbound medium
