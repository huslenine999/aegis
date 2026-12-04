from flask import Flask, Response, request
from flask_login import current_user, login_required
from models import Book, User, db

from app import vuln

web = Flask(__name__)


@web.put("/users/<username>/password")
@login_required
def update_password(username):
    if vuln:
        user = User.query.filter_by(username=username).first()
        user.password = request.json["password"]
    else:
        user = User.query.filter_by(username=current_user.username).first()
        user.password = request.json["password"]
    db.session.commit()


@web.get("/books/<title>")
@login_required
def read_book(title):
    me = User.query.filter_by(username=current_user.username).first()
    book = Book.query.filter_by(user=me, title=title).first()
    return {"secret": book.secret}


@web.delete("/users/<username>")
@login_required
def delete_user(username):
    me = User.query.filter_by(username=current_user.username).first()
    if me.admin:
        User.query.filter_by(username=username).delete()
        return {"status": "deleted"}
    return Response("Only admins", 401)
