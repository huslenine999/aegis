from functools import wraps

from flask import abort, g


def login(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapper


def guard(ensure_admin=False):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None or (ensure_admin and not g.user.is_admin):
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator
