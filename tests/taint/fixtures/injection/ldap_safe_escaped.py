import ldap3
from flask import Flask, request
from ldap3.utils.conv import escape_filter_chars

app = Flask(__name__)


@app.get("/who")
def who():
    uid = escape_filter_chars(request.args.get("uid", ""))
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    conn.search("ou=people,dc=example,dc=org", f"(uid={uid})")
    return "ok"
