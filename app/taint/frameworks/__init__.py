"""Framework adapter registry and helpers shared by the adapters."""

import ast

from app.taint.callgraph import CallGraph, Function
from app.taint.consts import UNKNOWN, evaluate
from app.taint.model import Route

_HOPS = 8


def literal(cg: CallGraph, fn: Function, expr: ast.expr | None, hops: int = 0) -> object:
    """Constant value of a route argument, following single assignments and declared class-attribute defaults.

    Unlike branch pruning, this reads defaults such as `settings.API_V1_STR` that the
    environment could override: route paths are reported with their declared values.
    """
    if expr is None:
        return UNKNOWN

    def lookup(node: ast.expr) -> object:
        if hops >= _HOPS:
            return UNKNOWN
        qual = cg.qualify(fn, node)
        if qual in cg.values:
            scope, value = cg.values[qual]
            return literal(cg, scope, value, hops + 1)
        if isinstance(node, ast.Attribute):
            owner = cg.qualify(fn, node.value)
            if owner in cg.values:
                scope, value = cg.values[owner]
                owner = cg.qualify(scope, value.func) if isinstance(value, ast.Call) else None
            if owner in cg.classes:
                for cls in cg.mro(owner):
                    if f"{cls}.{node.attr}" in cg.values:
                        scope, value = cg.values[f"{cls}.{node.attr}"]
                        return literal(cg, scope, value, hops + 1)
        return UNKNOWN

    return evaluate(expr, lookup)


def keyword(call: ast.Call, name: str, position: int | None = None) -> ast.expr | None:
    found = next((k.value for k in call.keywords if k.arg == name), None)
    if found is None and position is not None and len(call.args) > position:
        return call.args[position]
    return found


def methods(cg: CallGraph, fn: Function, expr: ast.expr | None, default: tuple[str, ...]) -> tuple[str, ...]:
    value = literal(cg, fn, expr)
    if isinstance(value, (tuple, frozenset)) and all(isinstance(m, str) for m in value):
        return tuple(sorted(m.upper() for m in value))
    return default


def discover_routes(cg: CallGraph) -> tuple[Route, ...]:
    from app.taint.frameworks import aiohttp, connexion, django, fastapi, flask

    return tuple(sorted({*flask.routes(cg), *fastapi.routes(cg), *connexion.routes(cg), *aiohttp.routes(cg), *django.routes(cg)}))
