from flask import Flask, abort, jsonify
from flask_login import current_user, login_required
from models import Note

app = Flask(__name__)


@app.get("/notes/<int:note_id>")
@login_required
def read_note(note_id):
    note = Note.query.get_or_404(note_id)
    if note.owner_id != current_user.id:
        abort(403)
    return jsonify(body=note.body)


@app.get("/shared/<int:note_id>")
@login_required
def read_shared(note_id):
    note = Note.query.get_or_404(note_id)
    if not (current_user.is_admin or note.public or current_user.id == note.owner_id):
        return jsonify(error="forbidden"), 403
    return jsonify(body=note.body)
