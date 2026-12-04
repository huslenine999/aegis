import ldap
import ldap.filter
from flask import Flask, request

app = Flask(__name__)


@app.get("/who")
def who():
    query = ldap.filter.filter_format("(cn=%s)", [request.args.get("cn", "")])
    ldap.initialize("ldap://directory").search_s("dc=example,dc=org", ldap.SCOPE_SUBTREE, query)
    return "ok"
