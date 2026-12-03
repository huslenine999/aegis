"""django adapter (includes DRF): urls, function and class-based views, routers, generic-view handlers.

Generic views (DRF `ModelViewSet`, `RetrieveAPIView`, Django `DetailView`, ...) have no handler
code in the project. Each such class gets synthetic methods with the framework's default
behavior, placed on the class itself so `self.` calls dispatch to the project's overrides:
the action (`retrieve`, `get`, ...) and, unless the project defines one, `get_object`, which
fetches by the URL kwarg from `self.get_queryset()` and, for DRF, calls
`check_object_permissions`. Every synthetic node carries the class's line.
"""

import ast
import re

from app.taint.callgraph import CallGraph, Function, add_function, own_nodes
from app.taint.frameworks import keyword, literal
from app.taint.model import Route

PATHS = frozenset({"django.urls.path"})
REGEX_PATHS = frozenset({"django.urls.re_path", "django.conf.urls.url"})
INCLUDES = frozenset({"django.urls.include", "django.conf.urls.include"})
ROUTERS = frozenset({"rest_framework.routers.DefaultRouter", "rest_framework.routers.SimpleRouter"})
ACTION = "rest_framework.decorators.action"
VERBS = ("get", "post", "put", "patch", "delete")
_SAFE_CONVERTERS = frozenset({"int", "uuid"})
_CONVERTER = re.compile(r"<(?:(\w+):)?(\w+)>")
_GROUP = re.compile(r"\(\?P<(\w+)>([^()]*)\)")
_DEPTH = 8

_BODIES = {
    "read_one": "instance = self.get_object()\nreturn self.render(instance)",
    "read_many": "return self.render([o for o in self.get_queryset()])",
    "write_one": "instance = self.get_object()\ninstance.save()",
    "delete_one": "instance = self.get_object()\ninstance.delete()",
}
_VIEWSET_ACTIONS = {
    "list": ("GET", False), "create": ("POST", False), "retrieve": ("GET", True),
    "update": ("PUT", True), "partial_update": ("PATCH", True), "destroy": ("DELETE", True),
}
_ONE, _MANY = {"retrieve": "read_one"}, {"list": "read_many"}
_WRITE, _DELETE = {"update": "write_one", "partial_update": "write_one"}, {"destroy": "delete_one"}
# Framework base (package, class name) -> the methods it provides and what they do.
GENERIC: dict[tuple[str, str], dict[str, str]] = {
    ("rest_framework", "ModelViewSet"): _ONE | _MANY | _WRITE | _DELETE,
    ("rest_framework", "ReadOnlyModelViewSet"): _ONE | _MANY,
    ("rest_framework", "ListModelMixin"): _MANY,
    ("rest_framework", "RetrieveModelMixin"): _ONE,
    ("rest_framework", "UpdateModelMixin"): _WRITE,
    ("rest_framework", "DestroyModelMixin"): _DELETE,
    ("rest_framework", "GenericAPIView"): {},
    ("rest_framework", "GenericViewSet"): {},
    ("rest_framework", "ListAPIView"): {"get": "read_many"},
    ("rest_framework", "ListCreateAPIView"): {"get": "read_many"},
    ("rest_framework", "RetrieveAPIView"): {"get": "read_one"},
    ("rest_framework", "UpdateAPIView"): {"put": "write_one", "patch": "write_one"},
    ("rest_framework", "DestroyAPIView"): {"delete": "delete_one"},
    ("rest_framework", "RetrieveUpdateAPIView"): {"get": "read_one", "put": "write_one", "patch": "write_one"},
    ("rest_framework", "RetrieveDestroyAPIView"): {"get": "read_one", "delete": "delete_one"},
    ("rest_framework", "RetrieveUpdateDestroyAPIView"): {
        "get": "read_one", "put": "write_one", "patch": "write_one", "delete": "delete_one",
    },
    ("django", "SingleObjectMixin"): {},
    ("django", "MultipleObjectMixin"): {},
    ("django", "DetailView"): {"get": "read_one"},
    ("django", "ListView"): {"get": "read_many"},
    ("django", "UpdateView"): {"get": "read_one", "post": "write_one"},
    ("django", "DeleteView"): {"post": "delete_one"},
}


def _key(base: str) -> tuple[str, str]:
    return base.split(".", 1)[0], base.rsplit(".", 1)[-1]


def external_bases(cg: CallGraph, cls: str) -> set[str]:
    """Qualified bases from outside the project anywhere in `cls`'s MRO."""
    return {b for c in cg.mro(cls) for b in cg.classes.get(c, ()) if b not in cg.classes}


def is_drf(cg: CallGraph, cls: str | None) -> bool:
    return cls is not None and any(b.startswith("rest_framework.") for b in external_bases(cg, cls))


def _stub(source: str, line: int, col: int) -> ast.FunctionDef:
    node = ast.parse(source).body[0]
    assert isinstance(node, ast.FunctionDef)
    for sub in ast.walk(node):
        if "lineno" in sub._attributes:
            sub.lineno = sub.end_lineno = line  # type: ignore[attr-defined]
            sub.col_offset = sub.end_col_offset = col  # type: ignore[attr-defined]
    return node


def _indent(body: str) -> str:
    return "".join(f"    {line}\n" for line in body.splitlines())


def synthesize(cg: CallGraph) -> None:
    """Add the generic-view methods the project does not define (idempotent)."""
    planned: list[tuple[str, str, str]] = []
    for cls in sorted(cg.classes):
        bases = [_key(b) for b in external_bases(cg, cls)]
        if not any(b in GENERIC for b in bases):
            continue
        methods = {"get_object": "object"}
        for base in bases:
            methods |= GENERIC.get(base, {})
        planned += [(cls, name, kind) for name, kind in sorted(methods.items()) if cg.method(cls, name) is None]
    for cls, name, kind in planned:
        scope, klass = cg.class_nodes[cls]
        if kind == "object":
            body = 'obj = self.get_queryset().get(pk=self.kwargs["pk"])\n'
            if is_drf(cg, cls):
                body += "self.check_object_permissions(self.request, obj)\n"
            source = f"def get_object(self):\n{_indent(body + 'return obj')}"
        else:
            source = f"def {name}(self, request, *args, **kwargs):\n{_indent(_BODIES[kind])}"
        add_function(cg, f"{cls}.{name}", scope, _stub(source, klass.lineno, klass.col_offset), cls)


def convert(route: str, regex: bool) -> tuple[str, set[str]]:
    """Django route text → `{name}` path, and the parameters a converter or digit pattern coerces."""
    if not regex:
        safe = {name for converter, name in _CONVERTER.findall(route) if converter in _SAFE_CONVERTERS}
        return _CONVERTER.sub(r"{\2}", route), safe
    route = route.removeprefix("^").removesuffix("$")
    safe = {name for name, pattern in _GROUP.findall(route) if pattern in (r"\d+", "[0-9]+")}
    return re.sub(r"\\(\W)", r"\1", _GROUP.sub(r"{\1}", route)), safe


def _methods(cg: CallGraph, fn: Function) -> tuple[str, ...]:
    """HTTP methods a function view accepts, from `@api_view` / `@require_http_methods` style decorators."""
    scope = fn.parent or fn
    for decorator in getattr(fn.node, "decorator_list", ()):
        call = decorator if isinstance(decorator, ast.Call) else None
        short = (cg.qualify(scope, call.func if call else decorator) or "").rsplit(".", 1)[-1]
        if short in ("api_view", "require_http_methods"):
            value = literal(cg, scope, call.args[0] if call and call.args else None)
            if isinstance(value, tuple) and all(isinstance(m, str) for m in value):
                return tuple(sorted(m.upper() for m in value))  # type: ignore[union-attr]
            return ("GET",) if short == "api_view" else ("GET", "POST")
        if short in ("require_GET", "require_safe"):
            return ("GET",)
        if short == "require_POST":
            return ("POST",)
    return ("GET", "POST")


class _Collector:
    def __init__(self, cg: CallGraph) -> None:
        self.cg = cg
        self.out: list[Route] = []
        self.confs: dict[str, list[tuple[Function, ast.expr]]] = {}
        self.routers: dict[str, list[tuple[Function, ast.Call]]] = {}
        for fn in list(cg.functions.values()):
            if not isinstance(fn.node, ast.Module):
                continue
            for node in own_nodes(fn.node):
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.value, ast.Call):
                    target = cg.qualify(fn, node.targets[0])
                    if target and cg.qualify(fn, node.value.func) in ROUTERS:
                        self.routers.setdefault(target, [])
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and node.value is not None:
                    targets, value = [node.target], node.value
                else:
                    continue
                if any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in targets):
                    self.confs.setdefault(fn.module.name, []).append((fn, value))
        for fn in list(cg.functions.values()):
            for node in own_nodes(fn.node):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "register":
                    owner = cg.qualify(fn, node.func.value)
                    if owner in self.routers:
                        self.routers[owner].append((fn, node))

    def run(self) -> list[Route]:
        included = {
            module for entries in self.confs.values() for fn, value in entries for call in ast.walk(value)
            if isinstance(call, ast.Call) and self.cg.qualify(fn, call.func) in INCLUDES and call.args
            for module in [self._module(fn, call.args[0])] if module
        }
        for module in sorted(set(self.confs) - included):
            for fn, value in self.confs[module]:
                self.patterns(fn, value, "", set(), 0)
        return self.out

    def _module(self, fn: Function, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Tuple) and expr.elts:
            expr = expr.elts[0]
        value = literal(self.cg, fn, expr)
        name = value if isinstance(value, str) else self.cg.qualify(fn, expr)
        return name if name in self.confs else None

    def _router(self, fn: Function, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Attribute) and expr.attr == "urls":
            owner = self.cg.qualify(fn, expr.value)
            return owner if owner in self.routers else None
        return None

    def patterns(self, fn: Function, value: ast.expr, prefix: str, safe: set[str], depth: int) -> None:
        if depth > _DEPTH:
            return
        if isinstance(value, (ast.List, ast.Tuple)):
            for element in value.elts:
                self.patterns(fn, element, prefix, safe, depth + 1)
        elif isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            self.patterns(fn, value.left, prefix, safe, depth + 1)
            self.patterns(fn, value.right, prefix, safe, depth + 1)
        elif router := self._router(fn, value):
            self.router(router, prefix, safe)
        elif isinstance(value, ast.Call):
            self.entry(fn, value, prefix, safe, depth)

    def entry(self, fn: Function, call: ast.Call, prefix: str, safe: set[str], depth: int) -> None:
        cg = self.cg
        kind = cg.qualify(fn, call.func)
        route = literal(cg, fn, call.args[0]) if call.args else None
        if (kind not in PATHS and kind not in REGEX_PATHS) or len(call.args) < 2 or not isinstance(route, str):
            return
        path, coerced = convert(route, kind in REGEX_PATHS)
        path, safe = prefix + path, safe | coerced
        view = call.args[1]
        if isinstance(view, ast.Call) and cg.qualify(fn, view.func) in INCLUDES and view.args:
            target = view.args[0]
            if isinstance(target, ast.List):
                self.patterns(fn, target, path, safe, depth + 1)
            elif router := self._router(fn, target):
                self.router(router, path, safe)
            elif module := self._module(fn, target):
                for conf_fn, value in self.confs[module]:
                    self.patterns(conf_fn, value, path, safe, depth + 1)
            return
        where = (fn.module.path, call.lineno)
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
            cls = cg.qualify(fn, view.func.value)
            if cls not in cg.classes:
                return
            mapping = view.args[0] if view.args and isinstance(view.args[0], ast.Dict) else None
            pairs = (
                [(literal(cg, fn, k), literal(cg, fn, v)) for k, v in zip(mapping.keys, mapping.values) if k is not None]
                if mapping else [(verb, verb) for verb in VERBS]
            )
            for verb, action in pairs:
                if isinstance(verb, str) and isinstance(action, str):
                    self.add(path, verb.upper(), cg.method(cls, action), where, safe)
            return
        handler = cg.resolve(fn, view)[0]
        if handler and not handler.endswith(".__init__"):
            for method in _methods(cg, cg.functions[handler]):
                self.add(path, method, handler, where, safe)

    def _attr(self, cls: str, name: str) -> tuple[Function, ast.expr] | None:
        return next((self.cg.values[f"{c}.{name}"] for c in self.cg.mro(cls) if f"{c}.{name}" in self.cg.values), None)

    def router(self, router: str, prefix: str, safe: set[str]) -> None:
        cg = self.cg
        for fn, call in self.routers[router]:
            base = literal(cg, fn, keyword(call, "prefix", 0))
            viewset = keyword(call, "viewset", 1)
            cls = cg.qualify(fn, viewset) if viewset is not None else None
            if not isinstance(base, str) or cls not in cg.classes:
                continue
            lookup = "pk"
            for name in ("lookup_field", "lookup_url_kwarg"):
                found = self._attr(cls, name)
                value = literal(cg, found[0], found[1]) if found else None
                lookup = value if isinstance(value, str) else lookup
            collection, detail = f"{prefix}{base}/", f"{prefix}{base}/{{{lookup}}}/"
            where = (fn.module.path, call.lineno)
            for action, (verb, is_detail) in _VIEWSET_ACTIONS.items():
                self.add(detail if is_detail else collection, verb, cg.method(cls, action), where, safe)
            owners = set(cg.mro(cls))
            for method in cg.functions.values():
                if method.cls in owners:
                    self._extra_action(method, collection, detail, where, safe)

    def _extra_action(self, method: Function, collection: str, detail: str, where: tuple[str, int], safe: set[str]) -> None:
        cg = self.cg
        scope = method.parent or method
        for decorator in getattr(method.node, "decorator_list", ()):
            if not isinstance(decorator, ast.Call) or cg.qualify(scope, decorator.func) != ACTION:
                continue
            url_path = literal(cg, scope, keyword(decorator, "url_path"))
            verbs = literal(cg, scope, keyword(decorator, "methods"))
            base = detail if literal(cg, scope, keyword(decorator, "detail", 0)) is True else collection
            path = base + (url_path if isinstance(url_path, str) else method.qualname.rsplit(".", 1)[-1]) + "/"
            for verb in verbs if isinstance(verbs, tuple) else ("get",):
                if isinstance(verb, str):
                    self.add(path, verb.upper(), method.qualname, where, safe)

    def add(self, path: str, method: str, handler: str | None, where: tuple[str, int], safe: set[str]) -> None:
        if handler:
            names = set(re.findall(r"\{(\w+)\}", path))
            self.out.append(Route("/" + path.lstrip("/"), method, handler, "django", *where, safe=tuple(sorted(safe & names))))


def routes(cg: CallGraph) -> list[Route]:
    synthesize(cg)
    return _Collector(cg).run()
