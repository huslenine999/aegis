from flask import Flask, jsonify

from auth import guard, login
from models import Note, User

app = Flask(__name__)


@app.get("/notes")
@login
def notes():
    return jsonify([n.body for n in Note.query.all()])


@app.get("/admin/users")
@guard(ensure_admin=True)
def users():
    return jsonify([u.name for u in User.query.all()])


@app.get("/staff/users")
@guard()
def staff():
    return jsonify([u.name for u in User.query.all()])
