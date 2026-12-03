import sqlite3

from flask import Flask, jsonify
from flask_login import current_user, login_required

app = Flask(__name__)


@app.get("/notes/<int:note_id>")
@login_required
def read_note(note_id):
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT body FROM notes WHERE id = ?", (note_id,))
    row = cur.fetchone()
    return jsonify(row)  # expect: authz.bola.authn_only medium


@app.get("/mine/<int:note_id>")
@login_required
def read_mine(note_id):
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT body FROM notes WHERE id = ? AND owner_id = ?", (note_id, current_user.id))
    return jsonify(cur.fetchone())
