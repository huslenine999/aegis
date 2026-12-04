from flask import Flask, jsonify
from flask_httpauth import HTTPBasicAuth, HTTPTokenAuth, MultiAuth
from models import Note, db

app = Flask(__name__)
token_auth = HTTPTokenAuth()
basic_auth = HTTPBasicAuth()
multi_auth = MultiAuth(basic_auth, token_auth)


@app.get("/notes/<int:note_id>")
@token_auth.login_required
def read_note(note_id):
    return jsonify(db.get_or_404(Note, note_id).to_dict())  # expect: authz.bola.authn_only medium


@app.get("/mine/<int:note_id>")
@multi_auth.login_required()
def read_mine(note_id):
    note = Note.query.filter_by(id=note_id, owner_id=multi_auth.current_user().id).first_or_404()
    return jsonify(body=note.body)


@app.get("/checked/<int:note_id>")
@basic_auth.login_required
def read_checked(note_id):
    note = db.get_or_404(Note, note_id)
    if note.owner_id != basic_auth.current_user().id:
        return jsonify(error="forbidden"), 403
    return jsonify(body=note.body)


@app.get("/optional/<int:note_id>")
@token_auth.login_required(optional=True)
def read_optional(note_id):
    return jsonify(db.get_or_404(Note, note_id).to_dict())  # expect: authz.bola.unbound medium
