import acl
from flask import Flask, abort, jsonify
from flask_login import current_user, login_required
from models import Note

app = Flask(__name__)


@app.get("/notes/<int:note_id>")
@login_required
def read_note(note_id):
    note = Note.query.get_or_404(note_id)
    if not acl.can_view(current_user, note):
        abort(403)
    return jsonify(body=note.body)  # expect: authz.bola.opaque medium
