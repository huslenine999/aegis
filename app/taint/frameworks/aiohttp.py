"""aiohttp adapter: `web.RouteTableDef` decorators, `router.add_*`, `web.get(...)` route defs, class views."""

import ast
import re

from app.taint.callgraph import CallGraph, Function, own_nodes
from app.taint.frameworks import keyword, literal
from app.taint.model import Route

TABLES = frozenset({"aiohttp.web.RouteTableDef", "aiohttp.web_routedef.RouteTableDef"})
VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_VIEW_VERBS = ("get", "post", "put", "patch", "delete")
_PARAM = re.compile(r"\{(\w+)(?::[^{}]*(?:\{[^{}]*\}[^{}]*)*)?\}")


def _add(cg: CallGraph, fn: Function, out: list[Route], verb: str, path: object, view: ast.expr | None, line: int) -> None:
    if not isinstance(path, str) or view is None:
        return
    path = _PARAM.sub(r"{\1}", path)
    target = cg.qualify(fn, view)
    if verb == "view" or target in cg.classes:
        if target in cg.classes:
            for name in _VIEW_VERBS:
                handler = cg.method(target, name)
                if handler:
                    out.append(Route(path, name.upper(), handler, "aiohttp", fn.module.path, line))
        return
    handler = cg.resolve(fn, view)[0]
    if handler:
        out.append(Route(path, verb.upper(), handler, "aiohttp", fn.module.path, line))


def routes(cg: CallGraph) -> list[Route]:
    tables: set[str] = set()
    for fn in list(cg.functions.values()):
        for node in own_nodes(fn.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.value, ast.Call):
                target = cg.qualify(fn, node.targets[0])
                if target and cg.qualify(fn, node.value.func) in TABLES:
                    tables.add(target)
    out: list[Route] = []
    for fn in list(cg.functions.values()):
        for node in own_nodes(fn.node):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for decorator in node.decorator_list:
                    if (
                        isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                        and cg.qualify(fn, decorator.func.value) in tables
                    ):
                        verb = decorator.func.attr
                        if verb in VERBS or verb == "view":
                            path = literal(cg, fn, keyword(decorator, "path", 0))
                            _add(cg, fn, out, verb, path, ast.Name(node.name, ast.Load()), decorator.lineno)
                        elif verb == "route" and len(decorator.args) > 1:
                            method = literal(cg, fn, decorator.args[0])
                            path = literal(cg, fn, decorator.args[1])
                            if isinstance(method, str):
                                _add(cg, fn, out, method.lower(), path, ast.Name(node.name, ast.Load()), decorator.lineno)
            if not isinstance(node, ast.Call) or not isinstance(node.func, (ast.Attribute, ast.Name)):
                continue
            qual = cg.qualify(fn, node.func) or ""
            name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
            if qual.startswith(("aiohttp.web.", "aiohttp.web_routedef.")):
                short = qual.rsplit(".", 1)[-1]
                if short in VERBS or short == "view":
                    _add(cg, fn, out, short, literal(cg, fn, keyword(node, "path", 0)), keyword(node, "handler", 1), node.lineno)
                elif short == "route" and len(node.args) > 2:
                    method = literal(cg, fn, node.args[0])
                    if isinstance(method, str):
                        _add(cg, fn, out, method.lower(), literal(cg, fn, node.args[1]), node.args[2], node.lineno)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "router":
                if name.startswith("add_") and name[4:] in VERBS | {"view"}:
                    _add(cg, fn, out, name[4:], literal(cg, fn, keyword(node, "path", 0)), keyword(node, "handler", 1), node.lineno)
                elif name == "add_route" and len(node.args) > 2:
                    method = literal(cg, fn, node.args[0])
                    if isinstance(method, str):
                        _add(cg, fn, out, method.lower(), literal(cg, fn, node.args[1]), node.args[2], node.lineno)
    return out
