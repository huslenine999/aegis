import ldap3
from flask import Flask, request

app = Flask(__name__)


@app.get("/who")
def who():
    uid = request.args.get("uid", "")
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    conn.search("ou=people,dc=example,dc=org", f"(uid={uid})")  # expect: ldap
    return "ok"
