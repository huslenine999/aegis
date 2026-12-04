from flask import Flask, abort
from flask_login import current_user, login_required
from models import User, db

app = Flask(__name__)


@app.delete("/users/<username>")
@login_required
def delete_user(username):
    me = User.query.filter_by(username=current_user.username).first()
    if not me.is_admin:
        abort(403)
    victim = User.query.filter_by(username=username).first()
    db.session.delete(victim)
    db.session.commit()


@app.delete("/accounts/<username>")
@login_required
def delete_account(username):
    me = User.query.filter_by(username=current_user.username).first()
    if not me.active:
        abort(403)
    victim = User.query.filter_by(username=username).first()
    db.session.delete(victim)  # expect: authz.bola.authn_only medium
    db.session.commit()
