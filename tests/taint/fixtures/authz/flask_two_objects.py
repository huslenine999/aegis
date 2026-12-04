from flask import Flask, abort, jsonify, request
from flask_login import current_user, login_required
from models import Folder, Note, db

app = Flask(__name__)


@app.get("/folders/<int:folder_id>/notes/<int:note_id>")
@login_required
def read_wrong_object(folder_id, note_id):
    folder = Folder.query.get_or_404(folder_id)
    note = Note.query.get_or_404(note_id)
    if folder.owner_id != current_user.id:
        abort(403)
    return jsonify(body=note.body)  # expect: authz.bola.authn_only medium


@app.get("/folders/<int:folder_id>/items/<int:note_id>")
@login_required
def read_right_object(folder_id, note_id):
    folder = Folder.query.get_or_404(folder_id)
    note = Note.query.get_or_404(note_id)
    if note.owner_id != current_user.id:
        abort(403)
    return jsonify(body=note.body, folder=folder.name)  # expect: authz.bola.authn_only medium


@app.get("/folders/<int:folder_id>/both/<int:note_id>")
@login_required
def read_both_checked(folder_id, note_id):
    folder = Folder.query.get_or_404(folder_id)
    note = Note.query.get_or_404(note_id)
    if folder.owner_id != current_user.id or note.owner_id != current_user.id:
        abort(403)
    return jsonify(body=note.body, folder=folder.name)


@app.post("/folders/<int:folder_id>/notes/<int:note_id>")
@login_required
def edit_wrong_object(folder_id, note_id):
    folder = Folder.query.get_or_404(folder_id)
    note = Note.query.get_or_404(note_id)
    if folder.owner_id != current_user.id:
        abort(403)
    note.body = request.form["body"]  # expect: authz.bola.authn_only medium
    db.session.commit()
    return "", 204
