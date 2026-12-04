import ldap3
from flask import Flask, request

app = Flask(__name__)


@app.get("/who")
def who():
    number = int(request.args.get("n", "0"))
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    conn.search("dc=example,dc=org", f"(employeeNumber={number})")
    return "ok"
