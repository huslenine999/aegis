import os

from aiohttp import web


async def ping(request):
    data = await request.post()
    os.system("ping -c 1 " + data["host"])  # expect: cmd
    return web.Response(text="ok")


def make_app():
    app = web.Application()
    app.router.add_post("/ping", ping)
    return app
