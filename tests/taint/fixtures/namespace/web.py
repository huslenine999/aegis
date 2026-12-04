from flask import request


def register(app):
    @app.route("/people")
    def people():
        import shared.wrappers

        view = shared.wrappers.RequestView(request)
        who = view.query("who")
        conn = shared.wrappers.directory()
        conn.search("ou=people,dc=example,dc=org", f"(cn={who})")  # expect: ldap
        return "done"
