from flask import Flask, jsonify
from flask_login import current_user, login_required
from models import Note, User

app = Flask(__name__)


@app.get("/notes/<int:note_id>")
@login_required
def read_note(note_id):
    note = Note.query.filter_by(id=note_id, owner_id=current_user.id).first_or_404()
    return jsonify(body=note.body)


@app.get("/notes")
@login_required
def list_notes():
    return jsonify([n.body for n in Note.query.filter_by(owner_id=current_user.id).all()])


@app.get("/filtered")
@login_required
def list_filtered():
    return jsonify([n.body for n in Note.query.all() if n.owner_id == current_user.id])


@app.get("/profile")
@login_required
def profile():
    user = User.query.filter_by(id=current_user.id).first()
    return jsonify(email=user.email)
