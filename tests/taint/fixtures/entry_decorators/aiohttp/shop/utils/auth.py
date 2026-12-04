from functools import wraps

from aiohttp.web import HTTPForbidden, HTTPUnauthorized


def authorize(ensure_admin=False):
    def decorator(handler):
        @wraps(handler)
        async def wrapper(request):
            user = await current_user(request)
            if user is None:
                raise HTTPUnauthorized()
            if ensure_admin and not user.is_admin:
                raise HTTPForbidden()
            return await handler(request)
        return wrapper
    return decorator


async def current_user(request):
    return request.app["users"].get(request.get("user_id"))
