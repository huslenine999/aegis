from aiohttp import web

routes = web.RouteTableDef()
NOTES = {}


@routes.get("/notes/{note_id}")
async def read(request):
    note = NOTES.get(request.match_info["note_id"])
    return web.json_response(note)  # expect: authz.bola.unbound medium


@routes.get("/public/{note_id}")
async def read_public(request):
    note = NOTES[request.match_info["note_id"]]
    if not note["public"]:
        raise web.HTTPForbidden()
    return web.json_response(note)


@routes.delete("/notes/{note_id}")
async def drop(request):
    NOTES.pop(request.match_info["note_id"])  # expect: authz.bola.unbound medium
    return web.Response(status=204)
