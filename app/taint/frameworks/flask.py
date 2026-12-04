"""flask adapter: routes, sources, deny exits."""

import ast
import re

from app.taint.callgraph import CallGraph, Function, own_nodes
from app.taint.frameworks import keyword, literal, methods
from app.taint.model import Route

APPS = frozenset({"flask.Flask", "flask.app.Flask"})
BLUEPRINTS = frozenset({"flask.Blueprint", "flask.blueprints.Blueprint"})
SHORTCUTS = frozenset({"get", "post", "put", "patch", "delete"})
_CONVERTER = re.compile(r"<(?:[^<>:]+:)?([^<>]+)>")
_DEPTH = 8


def join(prefix: str, rule: str) -> str:
    """Flask's `url_prefix` + rule joining."""
    if not prefix:
        return rule
    return "/".join((prefix.rstrip("/"), rule.lstrip("/"))) if rule else prefix


def _app_parameter(cg: CallGraph, fn: Function, expr: ast.expr) -> bool:
    """`def init(app): @app.route(...)` in a module that imports flask: the app is passed in by a registrar."""
    return (
        isinstance(expr, ast.Name) and not isinstance(fn.node, (ast.Module, ast.Lambda))
        and any(a.arg == expr.id and a.annotation is None for a in fn.node.args.args)
        and any(name.partition(".")[0] == "flask" for name in cg.index.imports[fn.module.name].values())
    )


def routes(cg: CallGraph) -> list[Route]:
    objects: dict[str, str | None] = {}  # app / blueprint -> blueprint url_prefix (None for apps)
    mounts: list[tuple[str, str, object]] = []  # (parent, blueprint, url_prefix)
    rules: list[tuple[str, object, tuple[str, ...], str, str, int]] = []  # (object, rule, methods, handler, file, line)
    for fn in list(cg.functions.values()):
        for node in own_nodes(fn.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.value, ast.Call):
                constructor = cg.qualify(fn, node.value.func)
                target = cg.qualify(fn, node.targets[0])
                if target and constructor in APPS:
                    objects[target] = None
                elif target and constructor in BLUEPRINTS:
                    prefix = literal(cg, fn, keyword(node.value, "url_prefix"))
                    objects[target] = prefix if isinstance(prefix, str) else ""
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                owner = cg.qualify(fn, node.func.value)
                if node.func.attr == "register_blueprint" and owner and node.args:
                    child = cg.qualify(fn, node.args[0])
                    if child:
                        mounts.append((owner, child, literal(cg, fn, keyword(node, "url_prefix"))))
                elif node.func.attr == "add_url_rule" and owner:
                    view = keyword(node, "view_func", 2)
                    handler = cg.resolve(fn, view)[0] if view is not None else None
                    if handler:
                        rule_methods = methods(cg, fn, keyword(node, "methods"), ("GET",))
                        rule = literal(cg, fn, keyword(node, "rule", 0))
                        rules.append((owner, rule, rule_methods, handler, fn.module.path, node.lineno))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                handler = cg.by_node[node].qualname
                for decorator in node.decorator_list:
                    if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
                        continue
                    verb = decorator.func.attr
                    if verb != "route" and verb not in SHORTCUTS:
                        continue
                    owner = cg.qualify(fn, decorator.func.value)
                    if owner and _app_parameter(cg, fn, decorator.func.value):
                        objects.setdefault(owner, None)
                    default = ("GET",) if verb == "route" else (verb.upper(),)
                    rule_methods = methods(cg, fn, keyword(decorator, "methods"), default) if verb == "route" else default
                    rule = literal(cg, fn, keyword(decorator, "rule", 0))
                    if owner:
                        rules.append((owner, rule, rule_methods, handler, fn.module.path, decorator.lineno))

    def prefixes(obj: str, depth: int = 0) -> list[str]:
        own = objects.get(obj) or ""
        parents = [(parent, prefix) for parent, child, prefix in mounts if child == obj and parent in objects]
        if not parents or depth >= _DEPTH:
            return [own]
        return [
            join(base, prefix if isinstance(prefix, str) else own)
            for parent, prefix in parents
            for base in prefixes(parent, depth + 1)
        ]

    out: list[Route] = []
    for owner, rule, rule_methods, handler, file, line in rules:
        if owner not in objects or not isinstance(rule, str):
            continue
        for prefix in prefixes(owner):
            path = _CONVERTER.sub(r"{\1}", join(prefix, rule))
            out.extend(Route(path, method, handler, "flask", file, line) for method in rule_methods)
    return out
