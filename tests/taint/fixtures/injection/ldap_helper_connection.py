import ldap3
from flask import Flask, request

app = Flask(__name__)


def connect():
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    return conn


@app.get("/who")
def who():
    mail = request.args.get("mail", "")
    conn = connect()
    conn.search("dc=example,dc=org", search_filter=f"(mail={mail})")  # expect: ldap
    return "ok"
