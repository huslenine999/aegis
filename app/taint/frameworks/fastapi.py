"""fastapi adapter: routes, sources, deny exits."""

import ast

from app.taint.callgraph import CallGraph, Function, own_nodes
from app.taint.frameworks import keyword, literal, methods
from app.taint.model import Route

APPS = frozenset({"fastapi.FastAPI", "fastapi.applications.FastAPI"})
ROUTERS = frozenset({"fastapi.APIRouter", "fastapi.routing.APIRouter"})
VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})
_DEPTH = 8


def _dependencies(cg: CallGraph, fn: Function, call: ast.Call) -> tuple[str, ...]:
    value = keyword(call, "dependencies")
    if not isinstance(value, (ast.List, ast.Tuple)):
        return ()
    return tuple(target for target in (cg.depends_call(fn, e) for e in value.elts) if target)


def _prefix(cg: CallGraph, fn: Function, call: ast.Call) -> str:
    value = literal(cg, fn, keyword(call, "prefix"))
    return value if isinstance(value, str) else ""


def routes(cg: CallGraph) -> list[Route]:
    objects: dict[str, tuple[bool, str, tuple[str, ...]]] = {}  # (is_app, prefix, dependencies)
    includes: list[tuple[str, str, str, tuple[str, ...]]] = []  # (parent, router, prefix, dependencies)
    found: list[tuple[str, str, tuple[str, ...], str, tuple[str, ...], str, int]] = []
    for fn in list(cg.functions.values()):
        for node in own_nodes(fn.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.value, ast.Call):
                constructor = cg.qualify(fn, node.value.func)
                target = cg.qualify(fn, node.targets[0])
                if target and constructor in APPS | ROUTERS:
                    objects[target] = (constructor in APPS, _prefix(cg, fn, node.value), _dependencies(cg, fn, node.value))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                owner = cg.qualify(fn, node.func.value)
                if not owner:
                    continue
                if node.func.attr == "include_router" and node.args:
                    child = cg.qualify(fn, node.args[0])
                    if child:
                        includes.append((owner, child, _prefix(cg, fn, node), _dependencies(cg, fn, node)))
                elif node.func.attr == "add_api_route" and len(node.args) > 1:
                    handler = cg.resolve(fn, node.args[1])[0]
                    path = literal(cg, fn, node.args[0])
                    if handler and isinstance(path, str):
                        verbs = methods(cg, fn, keyword(node, "methods"), ("GET",))
                        found.append((owner, path, verbs, handler, _dependencies(cg, fn, node), fn.module.path, node.lineno))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
                        continue
                    verb = decorator.func.attr
                    owner = cg.qualify(fn, decorator.func.value)
                    path = literal(cg, fn, keyword(decorator, "path", 0))
                    if not owner or not isinstance(path, str) or (verb not in VERBS and verb != "api_route"):
                        continue
                    verbs = methods(cg, fn, keyword(decorator, "methods"), ("GET",)) if verb == "api_route" else (verb.upper(),)
                    deps = _dependencies(cg, fn, decorator)
                    found.append((owner, path, verbs, cg.by_node[node].qualname, deps, fn.module.path, decorator.lineno))

    def mounts(obj: str, depth: int = 0) -> list[tuple[str, tuple[str, ...]]]:
        is_app, own_prefix, own_deps = objects[obj]
        parents = [(p, prefix, deps) for p, child, prefix, deps in includes if child == obj and p in objects]
        if is_app or not parents or depth >= _DEPTH:
            return [(own_prefix, own_deps)]
        return [
            (base + prefix + own_prefix, base_deps + deps + own_deps)
            for parent, prefix, deps in parents
            for base, base_deps in mounts(parent, depth + 1)
        ]

    out: list[Route] = []
    for owner, path, verbs, handler, deps, file, line in found:
        if owner not in objects:
            continue
        for prefix, mount_deps in mounts(owner):
            dependencies = tuple(dict.fromkeys(mount_deps + deps))
            out.extend(Route(prefix + path, verb, handler, "fastapi", file, line, dependencies) for verb in verbs)
    return out
