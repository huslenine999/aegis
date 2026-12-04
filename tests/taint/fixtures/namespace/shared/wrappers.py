import ldap3


class RequestView:
    def __init__(self, request):
        self.request = request

    def query(self, name):
        return self.request.args.get(name)


def directory():
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    return conn
