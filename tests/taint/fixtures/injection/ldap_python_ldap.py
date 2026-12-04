import ldap
from flask import Flask, request

app = Flask(__name__)


@app.get("/who")
def who():
    cn = request.args.get("cn", "")
    client = ldap.initialize("ldap://directory")
    client.search_s("dc=example,dc=org", ldap.SCOPE_SUBTREE, "(cn=" + cn + ")")  # expect: ldap
    return "ok"
