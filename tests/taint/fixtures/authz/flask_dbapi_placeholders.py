import sqlite3

from flask import Flask, jsonify
from flask_login import current_user, login_required

app = Flask(__name__)


@app.get("/swapped/<int:note_id>")
@login_required
def swapped(note_id):
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT body FROM notes WHERE owner_id = ? AND id = ?", (note_id, current_user.id))
    return jsonify(cur.fetchone())  # expect: authz.bola.authn_only medium


@app.get("/named/<int:note_id>")
@login_required
def named(note_id):
    cur = sqlite3.connect("db").cursor()
    cur.execute("SELECT body FROM notes WHERE id = :id AND owner_id = :owner", {"id": note_id, "owner": current_user.id})
    return jsonify(cur.fetchone())
