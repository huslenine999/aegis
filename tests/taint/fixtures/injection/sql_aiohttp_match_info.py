import sqlite3

from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/users/{name}")
async def user(request):
    conn = sqlite3.connect("db")
    return web.json_response(conn.execute("SELECT * FROM users WHERE name = '%s'" % request.match_info["name"]).fetchall())  # expect: sql.dbapi
