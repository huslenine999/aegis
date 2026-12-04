from flask import Flask, abort, request
from flask_httpauth import HTTPTokenAuth
from flask_login import current_user, login_required
from models import User, db

app = Flask(__name__)
token_auth = HTTPTokenAuth()


@app.put("/api/users/<int:id>")
@token_auth.login_required
def update_user(id):
    if token_auth.current_user().id != id:
        abort(403)
    user = db.get_or_404(User, id)
    user.from_dict(request.get_json())
    user.name = request.get_json()["name"]
    db.session.commit()
    return user.to_dict()


@app.get("/users/<int:user_id>")
@login_required
def read_self(user_id):
    if user_id == current_user.id:
        return User.query.get_or_404(user_id).to_dict()
    abort(404)


@app.put("/other/<int:id>/<int:other>")
@token_auth.login_required
def update_other(id, other):
    if token_auth.current_user().id != other:
        abort(403)
    user = db.get_or_404(User, id)
    user.name = request.get_json()["name"]  # expect: authz.bola.authn_only medium
    db.session.commit()


@app.put("/nodeny/<int:id>")
@token_auth.login_required
def update_no_deny(id):
    if token_auth.current_user().id != id:
        print("not yours")
    user = db.get_or_404(User, id)
    user.name = request.get_json()["name"]  # expect: authz.bola.authn_only medium
    db.session.commit()


@app.put("/rebound/<int:id>")
@token_auth.login_required
def update_rebound(id):
    if token_auth.current_user().id != id:
        abort(403)
    id = request.args["id"]
    user = db.get_or_404(User, id)
    user.name = request.get_json()["name"]  # expect: authz.bola.authn_only medium
    db.session.commit()
