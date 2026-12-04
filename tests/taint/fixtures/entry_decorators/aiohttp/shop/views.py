from aiohttp import web

from shop.utils.auth import authorize

routes = web.RouteTableDef()
ORDERS = {}


@routes.post("/orders/")
@authorize()
async def add_order(request):
    data = await request.post()
    ORDERS[data["id"]] = data["item"]
    return web.Response(status=201)


@routes.delete("/orders/{order_id}")
@authorize(ensure_admin=True)
async def drop_order(request):
    ORDERS.pop(request.match_info["order_id"])
    return web.Response(status=204)


@routes.delete("/carts/{cart_id}")
@authorize(ensure_admin=False)
async def drop_cart(request):
    ORDERS.pop(request.match_info["cart_id"])
    return web.Response(status=204)
