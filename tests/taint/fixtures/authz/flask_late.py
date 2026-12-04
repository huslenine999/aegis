from flask import Flask, abort, request
from flask_login import current_user, login_required
from models import Note, db

app = Flask(__name__)


@app.post("/notes/<int:note_id>")
@login_required
def edit_note(note_id):
    note = Note.query.get_or_404(note_id)
    note.body = request.form["body"]  # expect: authz.bola.late medium
    if note.owner_id != current_user.id:
        abort(403)
    db.session.commit()
    return "", 204


@app.delete("/notes/<int:note_id>")
@login_required
def delete_note(note_id):
    note = Note.query.get_or_404(note_id)
    if note.owner_id != current_user.id:
        abort(403)
    db.session.delete(note)
    db.session.commit()
    return "", 204
