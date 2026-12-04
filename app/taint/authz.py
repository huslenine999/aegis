"""Authorization analysis: object fetches, path conditions, binding labels (plan §3.5, §7.3, §7.4).

Each route handler is evaluated in a `Scope`: its pruned CFG with dominators and a
flow-insensitive map from local names to value tags (see `guards`). A helper is
evaluated in its own Scope under the call site's argument tags and constant
arguments, memoized per (function, arguments): that is the §6.8 parameterized summary.
`document_for(document_id)` returns an unbound object, `actor_for(request,
required=True)` returns normally only when AUTHN holds, `may_read(actor, document)`
substitutes its return condition.

A sink's path condition A(s) is the conjunction of
- the handler's entry condition (route and parameter dependencies, modeled decorators);
- each branch test whose `polarity` edge every path to s crosses (`allow_region`);
- the normal-return condition of each helper call that dominates s;
- for a read sink, the same for every node the object data passed through, so a value
  taken from `x if c else y`, or from a comprehension filtered by `c`, carries `c`.
"""

import ast
import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

from app.taint.callgraph import Function, _params, own_nodes
from app.taint.frameworks.django import is_drf
from app.taint.cfg import CFG, EXIT, RAISE, build_cfg, reachable_edges
from app.taint.consts import UNKNOWN, assumption_lookup, evaluate, prune
from app.taint.dominance import Dominance
from app.taint.engine import ALL
from app.taint.guards import DNF, FALSE, TRUE, Atom, Vocab, binds, classify, conj, disj, lit, render, text
from app.taint.model import Finding, Kind, Route, Step
from app.taint.policy import AuthzPolicy, Operation, normalize_path
from app.taint.principal import shape, source_shapes

MAX_INLINE = 4
_ROUNDS = 4
_RANK = {"UNBOUND": 0, "AUTHN_ONLY": 1, "LATE": 2, "OPAQUE": 3}
_PATH_PARAM = re.compile(r"\{(\w+)\}")
_PLACEHOLDER = r"(\?|%s|%\((\w+)\)s|:(\w+))"
METHOD = "<method>"  # Scope constant: the route's HTTP method, which `request.method` folds to (Django routes)
_SCOPES = (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_HINTS = {
    "UNBOUND": "Nothing ties the object to the caller here. Fetch it scoped to the caller, or deny unless the caller owns it (or has an allowed role).",
    "AUTHN_ONLY": "The check only proves the caller is logged in. Also require ownership or an allowed role before this point.",
    "OPAQUE": "A check here could not be classified. Model the helper or keep the check in analyzed project code.",
}
Tags = frozenset[tuple]
EMPTY: Tags = frozenset()
OBJ_KINDS = frozenset({"obj", "coll", "data", "objref"})


def _walk(root: ast.AST) -> Iterator[ast.AST]:
    """The nodes of an expression, without entering nested functions or lambdas."""
    todo = [root]
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, _SCOPES):
            todo.extend(ast.iter_child_nodes(node))


def _names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for e in target.elts for n in _names(e)]
    if isinstance(target, ast.Starred):
        return _names(target.value)
    return []


SELF: Tags = frozenset({("principal", "")})  # an object fetched by the principal's own key: its fields are the principal's


def _elements(tags: Tags) -> Tags:
    return frozenset(("obj", t[1]) if t[0] == "coll" else t for t in tags)


def _principal(tags: Tags) -> bool:
    return any(t[0] == "principal" for t in tags)


def _hashable(value: object) -> bool:
    return isinstance(value, (str, int, float, bool, type(None)))


def _model_name(expr: ast.expr) -> bool:
    name = expr.attr if isinstance(expr, ast.Attribute) else expr.id if isinstance(expr, ast.Name) else ""
    return name[:1].isupper()


class Scope:
    """One function under one binding of its parameters."""

    def __init__(self, az: "Authz", fn: Function, bound: dict[str, Tags], consts: dict[str, object],
                 returns_principal: bool, vocab: Vocab, depth: int) -> None:
        self.az, self.cg, self.fn, self.vocab, self.depth = az, az.cg, fn, vocab, depth
        self.file = fn.module.path
        ablated = "assume" in az.e.ablate
        base = (lambda _expr: UNKNOWN) if ablated else assumption_lookup(az.cg, fn, az.e.config.assume)

        def lookup(expr: ast.expr) -> object:
            if isinstance(expr, ast.Name) and expr.id in consts and az.cg.defining_scope(fn, expr.id) is fn:
                return consts[expr.id]
            if isinstance(expr, ast.Attribute) and expr.attr == "method" and METHOD in consts and shape(expr.value) in ("request", ("self", "request")):
                return consts[METHOD]
            if (qual := az.cg.qualify(fn, expr)) in az.constants:
                return az.constants[qual]
            return base(expr)

        self.lookup = lookup
        self.consts = consts
        self.cfg = self._cut_noreturn(build_cfg(fn.node) if ablated else prune(build_cfg(fn.node), lookup))
        self.dom = Dominance(self.cfg)
        self.node_of = self._node_map()
        self.branches = [n.id for n in self.cfg.nodes if n.kind == "branch" and self.dom.idom[n.id] is not None]
        self.env: dict[str, Tags] = dict(bound)
        self.single: dict[str, ast.expr] = {}
        self._cond: dict[int, DNF] = {}
        self._regions: dict[tuple[int, str], frozenset[int]] = {}
        self._memo: dict[tuple[str, bool], DNF] = {}
        self._calls: dict[int, list[ast.Call]] | None = None
        self._build_env(returns_principal)

    # -- CFG -------------------------------------------------------------------
    def _cut_noreturn(self, cfg: CFG) -> CFG:
        """`abort(403)` ends its path: its out-edges go to the exceptional exit."""
        dead = {
            n.id for n in cfg.nodes
            if n.kind == "stmt" and isinstance(n.ast, ast.Expr) and isinstance(n.ast.value, ast.Call)
            and self.cg.qualify(self.fn, n.ast.value.func) in self.az.e.models.noreturn
        }
        if not dead:
            return cfg
        edges = [e for e in cfg.edges if e[0] not in dead] + [(a, RAISE, "exc") for a in sorted(dead)]
        return CFG(cfg.nodes, reachable_edges(sorted(set(edges))))

    def _node_map(self) -> dict[int, int]:
        """id(AST node) → the innermost CFG node that evaluates it."""
        spans = []
        for node in self.cfg.nodes:
            a: Any = node.ast
            if a is None or node.kind == "with_exit":
                continue
            if isinstance(a, (ast.With, ast.AsyncWith)):
                roots = [r for i in a.items for r in (i.context_expr, i.optional_vars) if r is not None]
            elif isinstance(a, ast.Match):
                roots = [a.subject]
            elif isinstance(a, _SCOPES):
                roots = []
            elif node.kind == "loop":
                roots = [a.iter, a.target]
            elif node.kind == "handler":
                roots = [a.type] if a.type else []
            elif node.kind == "case":
                roots = [a.pattern]
            else:
                roots = [a]
            nodes = [sub for root in roots for sub in _walk(root)]
            spans.append((len(nodes), node.id, nodes))
        out: dict[int, int] = {}
        for _, node_id, nodes in sorted(spans, key=lambda s: (-s[0], s[1])):
            out.update(dict.fromkeys(map(id, nodes), node_id))
        return out

    def region(self, branch: int, label: str) -> frozenset[int]:
        key = (branch, label)
        if key not in self._regions:
            self._regions[key] = self.dom.allow_region(branch, label)
        return self._regions[key]

    def target(self, call: ast.Call) -> str | None:
        """The project function `call` resolves to; None for other calls, and for all under the interproc ablation."""
        target = self.cg.resolve(self.fn, call.func)[0]
        return target if target in self.cg.functions and "interproc" not in self.az.e.ablate else None

    def calls_at(self) -> dict[int, list[ast.Call]]:
        if self._calls is None:
            self._calls = {}
            for call in own_nodes(self.fn.node):
                if isinstance(call, ast.Call) and id(call) in self.node_of:
                    if self.target(call) or self._object_check(call):
                        self._calls.setdefault(self.node_of[id(call)], []).append(call)
        return self._calls

    # -- values ----------------------------------------------------------------
    def _build_env(self, returns_principal: bool) -> None:
        pairs: list[tuple[ast.AST, ast.expr, bool]] = []
        for node in own_nodes(self.fn.node):
            if isinstance(node, ast.Assign):
                pairs += [(t, node.value, False) for t in node.targets]
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
                pairs.append((node.target, node.value, False))
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                pairs.append((node.target, node.iter, True))
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                pairs.append((node.optional_vars, node.context_expr, False))
            elif returns_principal and isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                self.env[node.value.id] = self.env.get(node.value.id, EMPTY) | {("principal", "")}
        # Assignments in code the assumptions pruned (`if vuln:` with vuln=0) bind nothing.
        pairs = [p for p in pairs if (n := self.node_of.get(id(p[1]))) is None or self.dom.idom[n] is not None]
        counts = Counter(n for target, _, _ in pairs for n in _names(target))
        self.single = {t.id: v for t, v, it in pairs if not it and isinstance(t, ast.Name) and counts[t.id] == 1}
        for _ in range(_ROUNDS):
            changed = False
            for target, value, iterate in pairs:
                found = self.tags(value)
                found = _elements(found) if iterate else found
                for name in _names(target):
                    new = self.env.get(name, EMPTY) | found
                    if new != self.env.get(name, EMPTY):
                        self.env[name] = new
                        changed = True
            if not changed:
                break

    def const(self, expr: ast.expr) -> object:
        return evaluate(expr, self.lookup)

    def principal(self, expr: ast.AST) -> bool:
        az = self.az
        if isinstance(expr, ast.Call) and self.cg.qualify(self.fn, expr.func) in az.principal_calls:
            return True
        if isinstance(expr, (ast.Name, ast.Attribute)) and self.cg.qualify(self.fn, expr) in az.principal_names:
            return True
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "current_user":
            return az.httpauth(self.cg.qualify(self.fn, expr.func.value))
        return isinstance(expr, (ast.Call, ast.Subscript, ast.Attribute)) and shape(expr) in az.shapes

    def objref(self, expr: ast.AST) -> bool:
        """An item of a URL-kwargs mapping: `self.kwargs["pk"]`, `request.match_info.get("id")`."""
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get":
            expr = expr.func.value
        elif isinstance(expr, ast.Subscript):
            expr = expr.value
        else:
            return False
        return shape(expr) in self.az.objref_shapes

    def _stamp(self, tags: Tags, node: int | None) -> Tags:
        if node is None:
            return tags
        out = set()
        for t in tags:
            if t[0] == "obj":
                out.add(("data", t[1], "*", frozenset({node})))
            out.add(("data", t[1], t[2], t[3] | {node}) if t[0] == "data" else t)
        return frozenset(out)

    def tags(self, expr: ast.AST | None, stamp: bool = True) -> Tags:
        """Value tags of `expr`; with `stamp`, object data records the node that read it."""
        if expr is None or isinstance(expr, (ast.Constant, *_SCOPES, ast.Compare)):
            return EMPTY
        if self.principal(expr):
            return frozenset({("principal", "")})
        if self.objref(expr):
            return frozenset({("objref",)})
        if ("kinds" in self.az.e.ablate and isinstance(expr, ast.Call)
                and ALL in self.az.e.models.sanitizers.get(self.cg.qualify(self.fn, expr.func) or "", ())):
            return EMPTY  # one USER kind: int(ref) cleans it
        node = self.node_of.get(id(expr)) if stamp else None
        if isinstance(expr, ast.Name):
            return self._stamp(self.env.get(expr.id, EMPTY), node)
        if isinstance(expr, (ast.Call, ast.Subscript)):
            found = self.fetch(expr)
            if found is None and isinstance(expr, ast.Call):
                found = self._returned(expr)
            if found is not None:
                return self._stamp(found, node)
        if isinstance(expr, (ast.Subscript, ast.Attribute)):
            return self._member(expr, node)
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return EMPTY
        if isinstance(expr, ast.Call):
            parts = [*([expr.func.value] if isinstance(expr.func, ast.Attribute) else []), *expr.args, *(k.value for k in expr.keywords)]
        else:
            parts = [c for c in ast.iter_child_nodes(expr) if isinstance(c, ast.expr)]
        found = frozenset().union(*(self.tags(p, stamp) for p in parts))
        if isinstance(expr, (ast.BoolOp, ast.IfExp, ast.Await, ast.NamedExpr, ast.Starred)):
            return found  # the value is one of the operands
        return frozenset(t for t in found if t[0] != "obj")  # a copy or a container holds the object's data, not the object

    def _member(self, expr: ast.Subscript | ast.Attribute, node: int | None) -> Tags:
        if isinstance(expr, ast.Attribute):
            key = expr.attr
        else:
            value = self.const(expr.slice)
            key = str(value) if isinstance(value, (str, int)) else "*"
        out: set[tuple] = set()
        for t in self.tags(expr.value, False):
            if t[0] == "principal":
                out.add(("principal", key))
            elif t[0] == "obj":
                out.add(("field", t[1], key))
                if node is not None:
                    out.add(("data", t[1], key, frozenset({node})))
            elif t[0] == "data":
                out.add(("data", t[1], key if t[2] == "*" else t[2], t[3] | ({node} if node is not None else set())))
            elif t[0] in ("objref", "field"):
                out.add(t)
        return frozenset(out)

    def _returned(self, call: ast.Call) -> Tags | None:
        target = self.target(call)
        if target is None or target.endswith(".__init__"):
            return None
        callee = self.callee(call, target)
        return frozenset(t for t in callee.returns() if t[0] != "data") if callee else EMPTY

    def callee(self, call: ast.Call, target: str, returns_principal: bool = False) -> "Scope | None":
        fn = self.cg.functions[target]
        node = fn.node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        spec = node.args
        params = [a.arg for a in [*spec.posonlyargs, *spec.args]]
        if fn.cls and params[:1] in (["self"], ["cls"]) and isinstance(call.func, ast.Attribute):
            params.pop(0)
        bound: dict[str, Tags] = {}
        consts: dict[str, object] = {}

        def bind(name: str, expr: ast.expr) -> None:
            found = frozenset(t for t in self.tags(expr, False) if t[0] != "data")
            if found:
                bound[name] = found
            value = self.const(expr)
            if value is not UNKNOWN and _hashable(value):
                consts[name] = value

        for i, arg in enumerate(call.args):
            if isinstance(arg, ast.Starred):
                break
            if i < len(params):
                bind(params[i], arg)
        for keyword in call.keywords:
            if keyword.arg:
                bind(keyword.arg, keyword.value)
        positional = [*spec.posonlyargs, *spec.args]
        defaults: list[tuple[ast.arg, ast.expr]] = list(zip(positional[len(positional) - len(spec.defaults):], spec.defaults))
        defaults += [(a, d) for a, d in zip(spec.kwonlyargs, spec.kw_defaults) if d is not None]
        for param, default in defaults:
            value = evaluate(default, lambda _: UNKNOWN)
            if param.arg not in bound and param.arg not in consts and value is not UNKNOWN and _hashable(value):
                consts[param.arg] = value
        if METHOD in self.consts:
            consts[METHOD] = self.consts[METHOD]
        return self.az.scope(fn, bound, consts, returns_principal or self.principal(call), self.vocab, self.depth + 1)

    def returns(self) -> Tags:
        return frozenset().union(*(
            self.tags(n.value, False) for n in own_nodes(self.fn.node) if isinstance(n, (ast.Return, ast.Yield)) and n.value
        ))

    # -- fetches (plan §7.4) ---------------------------------------------------
    def store(self, expr: ast.expr) -> bool:
        """A dict-like value the function does not own: closure cell, module global, `self.` / `cls.` attribute."""
        while isinstance(expr, (ast.Subscript, ast.Attribute)):
            if isinstance(expr, ast.Subscript) and self.const(expr.slice) is UNKNOWN:
                return False
            if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id in ("self", "cls"):
                return True
            expr = expr.value
        if not isinstance(expr, ast.Name):
            return False
        owner = self.cg.defining_scope(self.fn, expr.id)
        if owner is None or owner is self.fn:
            return False
        qual = self.cg.qualify(self.fn, expr)
        expected = f"{owner.qualname}.{expr.id}" if owner.parent is None else f"{owner.qualname}.<locals>.{expr.id}"
        return qual == expected and qual not in self.cg.functions and qual not in self.cg.classes

    def fetch(self, expr: ast.Call | ast.Subscript) -> Tags | None:
        """Tags of an object fetch: unbound object / collection, EMPTY when scoped or SELF, None if not a fetch."""
        m = self.az.e.models.fetches
        if isinstance(expr, ast.Subscript):
            if self.store(expr.value) and self.const(expr.slice) is UNKNOWN:
                return self._keyed(expr, [("key", self.tags(expr.slice, False))])
            return None
        func = expr.func
        dj = m["django"]
        shortcut = dj["shortcuts"].get(self.cg.qualify(self.fn, func))
        if shortcut and expr.args:
            return self._django(expr, expr.args[0], shortcut == "collection")
        if not isinstance(func, ast.Attribute):
            return None
        method, receiver = func.attr, func.value
        if self.store(receiver):
            if method in m["store"]["get"] and expr.args:
                return self._keyed(expr, [("key", self.tags(expr.args[0], False))])
            return self._keyed(expr, [], collection=True) if method in m["store"]["collection"] else None
        sa = m["sqlalchemy"]
        if self._query(receiver):
            predicates = self._predicates(receiver)
            if method in sa["keyed"] and expr.args:
                predicates.append(("id", self.tags(expr.args[0], False)))
            if method in sa["object"] or method in sa["collection"]:
                return self._keyed(expr, predicates, collection=method in sa["collection"])
            return None
        if method in sa["keyed"] and len(expr.args) >= 2 and _model_name(expr.args[0]):
            return self._keyed(expr, [("id", self.tags(expr.args[1], False))])
        if method in dj["default_querysets"] and shape(receiver) == "self" and self.cg.resolve(self.fn, func)[0] is None:
            return self._keyed(expr, [], collection=True)  # the view's default queryset: Model.objects.all()
        if method in dj["object"] or method in dj["collection"]:
            found = self._django(expr, receiver, method in dj["collection"])
            if found is not None:
                return found
        db = m["dbapi"]
        if method in db["object"] or method in db["collection"]:
            return self._dbapi(expr, receiver, method in db["collection"])
        return None

    def _query(self, receiver: ast.expr) -> bool:
        sa = self.az.e.models.fetches["sqlalchemy"]
        return any(
            (isinstance(n, ast.Attribute) and n.attr in sa["query_attributes"])
            or (isinstance(n, ast.Call) and self.cg.qualify(self.fn, n.func) in sa["builders"])
            for n in _walk(receiver)
        )

    def _predicates(self, receiver: ast.expr) -> list[tuple[str, Tags]]:
        out = []
        for call in _walk(receiver):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr in self.az.e.models.fetches["sqlalchemy"]["predicates"]):
                continue
            out += [(k.arg, self.tags(k.value, False)) for k in call.keywords if k.arg]
            for arg in call.args:
                if isinstance(arg, ast.Compare) and len(arg.ops) == 1 and isinstance(arg.ops[0], ast.Eq):
                    column, value = arg.left, arg.comparators[0]
                    if not isinstance(column, ast.Attribute) or _principal(self.tags(column, False)):
                        column, value = value, column
                    if isinstance(column, ast.Attribute):
                        out.append((column.attr, self.tags(value, False)))
        return out

    def _dbapi(self, expr: ast.Call, receiver: ast.expr, collection: bool) -> Tags | None:
        execute = self.az.e.models.fetches["dbapi"]["execute"]
        if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute) and receiver.func.attr in execute:
            calls = [receiver]
        elif isinstance(receiver, ast.Name):
            calls = [
                c for c in own_nodes(self.fn.node)
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in execute
                and isinstance(c.func.value, ast.Name) and c.func.value.id == receiver.id
            ]
        else:
            return None
        for call in calls:
            if not call.args:
                continue
            found = self._sql(expr, call.args[0], call.args[1] if len(call.args) > 1 else None, collection)
            if found is not None:
                return found
        return None

    def _sql(self, expr: ast.expr, sql_expr: ast.expr, params: ast.expr | None, collection: bool) -> Tags | None:
        """A raw-SQL fetch: SCOPED when an owner column's placeholder is bound to a principal-derived parameter."""
        sql = self.const(sql_expr)
        if isinstance(sql, str) and params is not None:
            for f in self.vocab.owner_fields:
                for match in re.finditer(rf"\b{re.escape(f)}\s*=\s*{_PLACEHOLDER}", sql, re.IGNORECASE):
                    name = match.group(2) or match.group(3)
                    if name:
                        value = self._named(params, name)
                    else:
                        index = len(re.findall(r"\?|%s", sql[: match.start(1)]))
                        elts = params.elts if isinstance(params, (ast.Tuple, ast.List)) else []
                        value = elts[index] if index < len(elts) else None
                    if value is not None and _principal(self.tags(value, False)):
                        return EMPTY
        elts = params.elts if isinstance(params, (ast.Tuple, ast.List)) else [params] if params is not None else []
        return self._keyed(expr, [("sql", t) for e in elts for t in [self.tags(e, False)] if t], collection=collection)

    @staticmethod
    def _named(params: ast.expr, name: str) -> ast.expr | None:
        if isinstance(params, ast.Dict):
            return next((v for k, v in zip(params.keys, params.values) if isinstance(k, ast.Constant) and k.value == name), None)
        if isinstance(params, ast.Call):
            return next((k.value for k in params.keywords if k.arg == name), None)
        return None

    def _django(self, expr: ast.Call, base: ast.expr, collection: bool) -> Tags | None:
        """Django ORM: `Model.objects...`, a principal's related manager (SCOPED), a view's default queryset."""
        dj = self.az.e.models.fetches["django"]
        predicates = [(k.arg.split("__")[0], self.tags(k.value, False)) for k in expr.keywords if k.arg]
        while isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute) and base.func.attr in dj["collection"]:
            predicates += [(k.arg.split("__")[0], self.tags(k.value, False)) for k in base.keywords if k.arg]
            base = base.func.value
        tags = self.tags(base, False)
        if _principal(tags):
            return EMPTY  # request.user.notes.get(...)
        default = (
            isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute) and base.func.attr in dj["default_querysets"]
            and self.cg.resolve(self.fn, base.func)[0] is None  # super().get_queryset()
        ) or (isinstance(base, ast.Attribute) and base.attr in dj["default_querysets"] and shape(base.value) == "self")
        manager = isinstance(base, ast.Attribute) and base.attr in dj["managers"]
        model = not isinstance(expr.func, ast.Attribute) and _model_name(base)  # get_object_or_404(Model, ...)
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "raw":
            return self._sql(expr, expr.args[0], expr.args[1] if len(expr.args) > 1 else None, True) if manager and expr.args else None
        if manager or default or model:
            return self._keyed(expr, predicates, collection)
        if any(t[0] == "coll" for t in tags):
            found = self._keyed(expr, predicates, collection)
            return found if found is not None or collection else _elements(frozenset(t for t in tags if t[0] == "coll"))
        return None

    def _keyed(self, expr: ast.expr, predicates: list[tuple[str, Tags]], collection: bool = False) -> Tags | None:
        if any(_principal(t) and (column in self.vocab.owner_fields
                                  or (("principal", "") in t and f"{column}_id" in self.vocab.owner_fields))
               for column, t in predicates):
            return EMPTY  # SCOPED; `user=<the principal's own object>` is the relationship of owner field `user_id`
        if predicates and all(_principal(t) for _, t in predicates):
            return EMPTY if collection else SELF
        if not collection and not any(("objref",) in t for _, t in predicates):
            return None
        if not collection and self._self_key(expr):
            return SELF  # the key is the principal's own id
        oid = (self.file, getattr(expr, "lineno", 0), getattr(expr, "col_offset", 0))
        note = "unscoped collection fetch → UNBOUND_OBJ elements" if collection else "fetch by OBJ_REF → UNBOUND_OBJ"
        self.az.fetch_steps.setdefault(oid, Step(*oid, "fetch", text(expr), note))
        return frozenset({("coll" if collection else "obj", oid)})

    def _self_key(self, fetch: ast.expr) -> bool:
        """An OBJ_REF key of `fetch` equals the principal's id wherever the fetch runs (`if p.id != id: abort(403)`)."""
        at = self.node_of.get(id(fetch))
        stored = {n.id for n in own_nodes(self.fn.node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        keys = {
            n.id for n in _walk(fetch)
            if isinstance(n, ast.Name) and ("objref",) in self.env.get(n.id, EMPTY) and n.id not in stored
        }
        for b in self.branches if keys and at is not None else ():
            test = self.cfg.nodes[b].ast
            if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.NotEq))):
                continue
            sides = (test.left, test.comparators[0])
            for key, other in (sides, sides[::-1]):
                if (isinstance(key, ast.Name) and key.id in keys
                        and any(t[0] == "principal" and t[1] in ("", "id", "pk") for t in self.tags(other, False))
                        and at in self.region(b, "T" if isinstance(test.ops[0], ast.Eq) else "F")):
                    return True
        return False

    # -- conditions ------------------------------------------------------------
    def assigned(self, name: str) -> ast.expr | None:
        """A boolean local assigned once (`allowed = actor in {...}`), so tests on it read the assignment."""
        value = self.single.get(name)
        if value is None or self.cg.defining_scope(self.fn, name) is not self.fn:
            return None
        if any(t[0] in ("principal", "obj", "coll") for t in self.env.get(name, EMPTY)):
            return None
        if isinstance(value, (ast.Compare, ast.BoolOp)) or (isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not)):
            return value
        return value if isinstance(value, ast.Call) else None

    def call_condition(self, call: ast.Call, truth: bool, depth: int) -> DNF:
        target = self.target(call)
        if target and not target.endswith(".__init__"):
            callee = self.callee(call, target)
            return callee.returns_bool(truth) if callee else lit(Atom("OPAQUE", text(call), truth))
        parts = [*([call.func.value] if isinstance(call.func, ast.Attribute) else []), *call.args, *(k.value for k in call.keywords)]
        involved = any(t[0] in ("principal", "obj", "field") for p in parts for t in self.tags(p, False))
        return lit(Atom("OPAQUE" if involved else "OTHER", text(call), truth))

    def _edge(self, node_id: int, label: str) -> DNF:
        node = self.cfg.nodes[node_id]
        if node.kind == "branch" and label in ("T", "F") and isinstance(node.ast, ast.expr):
            return classify(self, node.ast, label == "T")
        return TRUE

    def cond(self, node_id: int) -> DNF:
        """A(n): the condition under which a path from entry reaches `node_id`."""
        if node_id not in self._cond:
            self._cond[node_id] = FALSE  # cycle guard
            if self.dom.idom[node_id] is None:
                return FALSE
            parts = [
                classify(self, self.cfg.nodes[b].ast, label == "T")  # type: ignore[arg-type]
                for b in self.branches if b != node_id
                for label in ("T", "F") if node_id in self.region(b, label)
            ]
            parts += [
                self.call_allow(call)
                for m, calls in self.calls_at().items() if m != node_id and self.dom.dominates(m, node_id)
                for call in calls
            ]
            self._cond[node_id] = conj(*parts)
        return self._cond[node_id]

    def _object_check(self, call: ast.Call) -> bool:
        """DRF `self.check_object_permissions(request, obj)` in a view method."""
        return (
            isinstance(call.func, ast.Attribute) and call.func.attr == "check_object_permissions" and len(call.args) > 1
            and shape(call.func.value) == "self" and is_drf(self.cg, self.cg._enclosing_class(self.fn))
        )

    def call_allow(self, call: ast.Call) -> DNF:
        if self._object_check(call):
            view = self.cg._enclosing_class(self.fn)
            obj = frozenset(t for t in self.tags(call.args[1], False) if t[0] != "data")
            return self.az.permissions(self.az.permission_classes(self.fn, view), obj, self.vocab, self.consts.get(METHOD))
        target = self.target(call)
        callee = self.callee(call, target, self.principal(call)) if target else None
        return callee.allow() if callee else TRUE

    def _exits(self) -> list[tuple[int, str]]:
        return [(a, label) for a, b, label in self.cfg.edges if b == EXIT]

    def allow(self) -> DNF:
        """Condition under which the function returns normally (deny-status returns excluded)."""
        if ("allow", True) not in self._memo:
            self._memo[("allow", True)] = disj(*(
                conj(self.cond(a), self._edge(a, label)) for a, label in self._exits() if not self.deny_return(a)
            ))
        return self._memo[("allow", True)]

    def returns_bool(self, truth: bool) -> DNF:
        """Condition under which the function returns a value whose truth is `truth`."""
        key = ("bool", truth)
        if key not in self._memo:
            self._memo[key] = FALSE  # recursion guard
            parts = []
            for a, label in self._exits():
                stmt = self.cfg.nodes[a].ast
                if isinstance(stmt, ast.Return) and stmt.value is not None:
                    parts.append(conj(self.cond(a), classify(self, stmt.value, truth)))
                elif not truth:
                    parts.append(conj(self.cond(a), self._edge(a, label)))
            self._memo[key] = disj(*parts)
        return self._memo[key]

    def deny_return(self, node_id: int) -> bool:
        """`return body, 403`, `return Response(..., 403)`, `return JSONResponse(status_code=403, ...)`."""
        stmt = self.cfg.nodes[node_id].ast
        if not isinstance(stmt, ast.Return) or stmt.value is None:
            return False
        value = stmt.value
        statuses = self.az.e.config.deny_statuses
        candidates: list[ast.expr] = []
        if isinstance(value, ast.Tuple) and value.elts:
            candidates.append(value.elts[-1])
        elif isinstance(value, ast.Call):
            if self.cg.qualify(self.fn, value.func) in self.az.e.models.deny_responses:
                return True
            candidates += [k.value for k in value.keywords if k.arg in ("status", "status_code")]
            if len(value.args) > 1 and text(value.func).endswith("Response"):
                candidates.append(value.args[1])
        return any(self._status(c) in statuses for c in candidates)

    def _status(self, expr: ast.expr) -> object:
        """A status constant; `status.HTTP_403_FORBIDDEN` style names carry their code."""
        value = self.const(expr)
        if value is UNKNOWN and isinstance(expr, ast.Attribute) and (match := re.fullmatch(r"HTTP_(\d{3})(?:_\w+)?", expr.attr)):
            return int(match.group(1))
        return value


class Authz:
    def __init__(self, engine: Any, policy: AuthzPolicy | None) -> None:
        self.e = engine
        self.cg = engine.cg
        self.policy = policy
        principal = engine.models.sources["principal"]
        sources = [*principal["exprs"], *engine.config.principal_sources, *(policy.principal_sources if policy else ())]
        self.shapes = source_shapes(sources)
        self.principal_names = frozenset(principal["names"])
        self.principal_calls = frozenset(principal["calls"])
        self.authn_decorators = frozenset(principal["authn_decorators"])
        self.httpauth_classes = frozenset(principal["httpauth"])
        self.constants = {k: tuple(v) if isinstance(v, list) else v for k, v in engine.models.sources["constants"].items()}
        self.objref_shapes = source_shapes(engine.models.fetches["objref_shapes"])
        self.scopes: dict[tuple, Scope | None] = {}
        self.fetch_steps: dict[tuple[str, int, int], Step] = {}

    def httpauth(self, qual: str | None) -> bool:
        """A module value built by a Flask-HTTPAuth constructor (`token_auth = HTTPTokenAuth()`)."""
        found = self.cg.values.get(qual or "")
        return found is not None and isinstance(found[1], ast.Call) and self.cg.qualify(found[0], found[1].func) in self.httpauth_classes

    def vocab(self, op: Operation | None) -> Vocab:
        models = self.e.models
        policy = self.policy
        spec = policy.objects.get(op.object) if policy and op and op.object else None
        defaults = models.sources["principal"]
        role_fields = tuple((role, f) for role, fields in defaults["role_fields"].items() for f in fields)
        return Vocab(
            owner_fields=frozenset(spec.owner_fields if spec else models.fetches["owner_fields"]),
            public_flags=frozenset([spec.public_flag] if spec and spec.public_flag else [] if spec else models.fetches["public_flags"]),
            role_literals=policy.role_literals if policy else (),
            role_fields=(policy.role_fields if policy else ()) + role_fields,
            authn_literals=policy.authn_literals if policy else (),
            authn_fields=frozenset(defaults["authn_fields"]),
        )

    def scope(self, fn: Function, bound: dict[str, Tags], consts: dict[str, object], returns_principal: bool,
              vocab: Vocab, depth: int) -> Scope | None:
        key = (fn.qualname, tuple(sorted(bound.items(), key=lambda kv: kv[0])), tuple(sorted(consts.items(), key=lambda kv: kv[0])),
               returns_principal, vocab)
        if key not in self.scopes:
            if depth > MAX_INLINE:
                return None
            self.scopes[key] = None  # recursion guard
            self.scopes[key] = Scope(self, fn, bound, consts, returns_principal, vocab, depth)
        return self.scopes[key]

    def _principal_dependency(self, target: str, vocab: Vocab) -> bool:
        if ("call", target.rsplit(".", 1)[-1]) in self.shapes:
            return True
        scope = self.scope(self.cg.functions[target], {}, {}, False, vocab, 1)
        return scope is not None and _principal(scope.returns())

    def permission_classes(self, fn: Function, view: str | None) -> list[tuple[Function, ast.expr | str]]:
        """DRF permission classes of a view: `@permission_classes`, `permission_classes`, then the settings default."""
        cg = self.cg
        for decorator in getattr(fn.node, "decorator_list", ()):
            if (isinstance(decorator, ast.Call) and decorator.args and isinstance(decorator.args[0], (ast.List, ast.Tuple))
                    and cg.qualify(fn.parent or fn, decorator.func) == "rest_framework.decorators.permission_classes"):
                return [(fn.parent or fn, e) for e in decorator.args[0].elts]
        found = next((cg.values[f"{c}.permission_classes"] for c in cg.mro(view) if f"{c}.permission_classes" in cg.values), None) if view else None
        if found:
            scope, value = found
            return [(scope, e) for e in value.elts] if isinstance(value, (ast.List, ast.Tuple)) else [(scope, value)]
        for qual, (scope, value) in sorted(cg.values.items()):
            if qual.endswith(".REST_FRAMEWORK") and isinstance(value, ast.Dict):
                for k, v in zip(value.keys, value.values):
                    if isinstance(k, ast.Constant) and k.value == "DEFAULT_PERMISSION_CLASSES" and isinstance(v, (ast.List, ast.Tuple)):
                        return [(scope, cg.index.canonical(e.value)) for e in v.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return [(fn, name) for name in self.e.models.sources["principal"]["drf_default"]]

    def permissions(self, classes: list[tuple[Function, ast.expr | str]], obj: Tags | None, vocab: Vocab, method: object) -> DNF:
        """Condition under which every permission class allows: `has_permission`, or `has_object_permission` on `obj`."""
        return conj(*(self._permission(scope, item, obj, vocab, method) for scope, item in classes))

    def _permission(self, scope: Function, item: ast.expr | str, obj: Tags | None, vocab: Vocab, method: object) -> DNF:
        if isinstance(item, ast.BinOp) and isinstance(item.op, (ast.BitAnd, ast.BitOr)):
            parts = [self._permission(scope, side, obj, vocab, method) for side in (item.left, item.right)]
            return conj(*parts) if isinstance(item.op, ast.BitAnd) else disj(*parts)
        qual = item if isinstance(item, str) else self.cg.qualify(scope, item) or text(item)
        short = qual.rsplit(".", 1)[-1]
        model = self.e.models.sources["principal"]["drf_permissions"].get(qual)
        if model is not None:
            if obj is not None or model == "any" or (model == "authenticated_writes" and method in ("GET", "HEAD", "OPTIONS")):
                return TRUE
            return lit(Atom("ROLE", short, True, "admin")) if model == "admin" else lit(Atom("AUTHN", short))
        if qual not in self.cg.classes:
            return lit(Atom("OPAQUE", short))
        target = self.cg.method(qual, "has_object_permission" if obj is not None else "has_permission")
        if target is None:
            return TRUE  # BasePermission allows
        fn = self.cg.functions[target]
        params = [a.arg for a in _params(fn.node)]  # type: ignore[arg-type]
        bound = {params[3]: obj} if obj and len(params) > 3 else {}
        checker = self.scope(fn, bound, {METHOD: method} if method else {}, False, vocab, 1)
        return checker.returns_bool(True) if checker else lit(Atom("OPAQUE", short))

    def _decorator_entry(self, fn: Function, vocab: Vocab, method: object) -> list[DNF]:
        """Django view decorators and mixins (plan §7.6)."""
        principal = self.e.models.sources["principal"]
        out: list[DNF] = []
        for decorator in getattr(fn.node, "decorator_list", ()):
            call = decorator if isinstance(decorator, ast.Call) else None
            name = self.cg.qualify(fn.parent or fn, call.func if call else decorator) or ""
            short = name.rsplit(".", 1)[-1]
            if name in principal["admin_decorators"]:
                out.append(lit(Atom("ROLE", f"@{short}", True, "admin")))
            elif name in principal["permission_decorators"]:
                out.append(conj(lit(Atom("AUTHN", f"@{short}")), lit(Atom("OTHER", text(decorator)))))
            elif name in principal["test_decorators"] and call and call.args:
                out.append(self._user_test(fn.parent or fn, call.args[0], vocab, method))
        if fn.cls and set(principal["authn_bases"]) & {b for c in self.cg.mro(fn.cls) for b in self.cg.classes.get(c, ())}:
            out.append(lit(Atom("AUTHN", "LoginRequiredMixin")))
        return out

    def _user_test(self, scope: Function, test: ast.expr, vocab: Vocab, method: object) -> DNF:
        """`user_passes_test(f)`: f's truth with its first parameter bound to the principal."""
        target = self.cg.by_node[test].qualname if isinstance(test, ast.Lambda) and test in self.cg.by_node else self.cg.resolve(scope, test)[0]
        fn = self.cg.functions.get(target or "")
        if fn is None or isinstance(fn.node, ast.Module):
            return lit(Atom("OPAQUE", text(test)))
        params = _params(fn.node)
        bound = {params[0].arg: frozenset({("principal", "")})} if params else {}
        checker = self.scope(fn, bound, {METHOD: method} if method else {}, False, vocab, 1)
        if checker is None:
            return lit(Atom("OPAQUE", text(test)))
        return classify(checker, fn.node.body, True) if isinstance(fn.node, ast.Lambda) else checker.returns_bool(True)

    def analyze(self) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for route in self.e.routes:
            op = self.policy.match(route.method, route.path) if self.policy else None
            if op is not None and (op.internal or op.op == "none" or op.enforced_externally):
                continue
            fn = self.cg.functions.get(route.handler)
            if fn is None or not isinstance(fn.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            try:
                found = list(self._handler(fn, route, op))
            except RecursionError:  # code nested too deep to analyze: an OPAQUE / LOW finding, never a crash
                self.e.limits[fn.qualname] = "recursion_limit"
                found = [self._unanalyzed(fn, route, op)]
            for finding in found:
                findings.setdefault(finding.fingerprint, finding)
        return list(findings.values())

    def _unanalyzed(self, fn: Function, route: Route, op: Operation | None) -> Finding:
        node: Any = fn.node
        function = op is not None and op.op == "function"
        rule_id = f"authz.{'bfla' if function else 'bola'}.opaque"
        return Finding(
            rule_id=rule_id, kind=Kind.UNBOUND_OBJ, cwe=285 if function else 639, severity="HIGH", confidence="LOW",
            endpoint=f"{route.method} {route.path}", function=fn.qualname, path=fn.module.path, line=node.lineno,
            flow=(Step(fn.module.path, node.lineno, node.col_offset, "sink", f"def {node.name}", "recursion limit: not analyzed"),),
            fix_hint=_HINTS["OPAQUE"], fingerprint=hashlib.sha256(json.dumps([rule_id, fn.qualname, "recursion_limit"]).encode()).hexdigest(),
            label="OPAQUE",
        )

    def _handler(self, fn: Function, route: Route, op: Operation | None) -> Iterator[Finding]:
        kind = op.op if op else {"GET": "read", "HEAD": "read", "DELETE": "delete"}.get(route.method, "write")
        allow = op.allow if op else (("owner", "admin", "public") if kind == "read" else ("owner", "admin"))
        vocab = self.vocab(op)
        node: Any = fn.node
        refs = set(_PATH_PARAM.findall(normalize_path(route.path)))
        if "kinds" in self.e.ablate:  # one USER kind: a route converter or type annotation that coerces cleans it
            refs &= {name for name, (_, cleaned) in self.e.handler_sources(fn).items() if ALL not in cleaned}
        bound: dict[str, Tags] = {a.arg: frozenset({("objref",)}) for a in _params(node) if a.arg in refs}
        entry: list[DNF] = []
        positional = [*node.args.posonlyargs, *node.args.args]
        defaults = dict(zip([a.arg for a in positional[len(positional) - len(node.args.defaults):]], node.args.defaults))
        defaults |= {a.arg: d for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults) if d is not None}
        for arg in _params(node):
            markers = [*self.cg._annotated_markers(fn, arg.annotation), (fn, defaults.get(arg.arg))]
            for scope_fn, marker in markers:
                target = self.cg.depends_call(scope_fn, marker)
                if target and self._principal_dependency(target, vocab):
                    bound[arg.arg] = bound.get(arg.arg, frozenset()) | {("principal", "")}
        for target in dict.fromkeys((*route.dependencies, *fn.dependencies)):
            dependency = self.scope(self.cg.functions[target], {}, {}, self._principal_dependency(target, vocab), vocab, 1)
            entry.append(dependency.allow() if dependency else TRUE)
        entry += [lit(Atom("AUTHN", f"@{d.rsplit('.', 1)[-1]}")) for d in fn.decorators if d in self.authn_decorators]
        for d in node.decorator_list:  # `@auth.login_required` / `()`; `optional=` or `role=` arguments are not modeled
            d = d.func if isinstance(d, ast.Call) and not d.args and not d.keywords else d
            if isinstance(d, ast.Attribute) and d.attr == "login_required" and self.httpauth(self.cg.qualify(fn.parent or fn, d.value)):
                entry.append(lit(Atom("AUTHN", f"@{text(d)}")))
        method = route.method if route.framework == "django" else None
        entry += self._decorator_entry(fn, vocab, method)
        for d in node.decorator_list:  # policy `principal.entry_decorators`: the project's own login decorators
            call = d if isinstance(d, ast.Call) else None
            name = self.cg.qualify(fn.parent or fn, call.func if call else d)
            kwargs = {k.arg: k.value.value for k in call.keywords if isinstance(k.value, ast.Constant)} if call else {}
            for qual, gives, when in self.policy.entry_decorators if self.policy else ():
                if qual == name and all(kwargs.get(k, UNKNOWN) == v for k, v in when):
                    atom = f"@{qual.rsplit('.', 1)[-1]}"
                    entry.append(lit(Atom("AUTHN", atom) if gives == "authn" else Atom("ROLE", atom, True, gives[5:])))
        if is_drf(self.cg, fn.cls) or "rest_framework.decorators.api_view" in fn.decorators:
            entry.append(self.permissions(self.permission_classes(fn, fn.cls), None, vocab, method))
        scope = self.scope(fn, bound, {METHOD: method} if method else {}, False, vocab, 0)
        if scope is None:
            return
        start = conj(*entry)
        declared = {n for s in own_nodes(node) if isinstance(s, (ast.Global, ast.Nonlocal)) for n in s.names}
        for stmt in own_nodes(node):
            node_id = scope.node_of.get(id(stmt))
            if node_id is None or scope.dom.idom[node_id] is None or not isinstance(stmt, ast.stmt):
                continue
            if isinstance(stmt, ast.Return):
                write = False
                if kind == "function" and scope.deny_return(node_id):
                    continue  # `return Response(..., 401)` denies: it is not the function's effect
                if kind == "function":
                    conds, oids = [(scope.cond(node_id), EMPTY)], set()
                else:
                    data = [
                        t for t in scope.tags(stmt.value)
                        if t[0] == "data" and not (op and t[2] in op.otherwise_fields)
                    ]
                    conds = [
                        (conj(scope.cond(node_id), *(scope.cond(m) for m in sorted(t[3]) if m != node_id)), frozenset({t[1]}))
                        for t in data
                    ]
                    oids = {t[1] for t in data}
            elif self._write(scope, stmt, declared, kind == "function"):
                write = True
                oids = {t[1] for n in _walk(stmt) if isinstance(n, ast.Name) for t in scope.env.get(n.id, EMPTY) if t[0] in ("obj", "coll", "data")}
                # A write through a collection or an OBJ_REF names its object by key, not by a fetched oid: any REL binds.
                tags = [t for n in _walk(stmt) if isinstance(n, ast.Name) for t in scope.env.get(n.id, EMPTY)]
                by_key = any(t[0] in ("coll", "objref") for t in tags) or any(scope.objref(n) for n in _walk(stmt))
                conds = [(scope.cond(node_id), frozenset() if by_key else frozenset(oids))]
            else:
                continue
            verdict = self._label(scope, node_id, [(conj(start, c), o) for c, o in conds], write, kind, allow)
            if verdict:
                yield self._finding(scope, route, op, kind, stmt, oids, bound, *verdict)

    def _write(self, scope: Scope, stmt: ast.stmt, declared: set[str], function: bool) -> bool:
        """A side effect on shared state: a nonlocal / global rebinding, a store into a non-local
        container or into a fetched object, `session.delete(obj)` / `obj.delete()`."""
        def touches(expr: ast.AST) -> bool:
            return any(
                any(t[0] in OBJ_KINDS for t in scope.env.get(n.id, EMPTY)) if isinstance(n, ast.Name) else scope.objref(n)
                for n in _walk(expr)
            )

        def holds_object(expr: ast.expr, collection: bool = False) -> bool:
            return any(t[0] == "obj" or (collection and t[0] == "coll") for t in scope.tags(expr, False))

        targets: list[ast.expr] = []
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
        elif isinstance(stmt, (ast.AugAssign, ast.AnnAssign)) and stmt.value is not None:
            targets = [stmt.target]
        elif isinstance(stmt, ast.Delete):
            targets = stmt.targets
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            if not isinstance(call.func, ast.Attribute):
                return False
            method, receiver = call.func.attr, call.func.value
            if method in self.e.models.fetches["store"]["write"] and scope.store(receiver):
                return function or touches(call)
            if method in self.e.models.fetches["object_writes"]:
                return holds_object(receiver, True) or any(holds_object(a) for a in call.args)
            return False
        hit = any(
            (isinstance(t, ast.Name) and t.id in declared)
            or (isinstance(t, (ast.Subscript, ast.Attribute)) and (scope.store(t.value) or holds_object(t.value)))
            for t in targets
        )
        return hit and (function or touches(stmt))

    def _label(self, scope: Scope, node_id: int, conds: list[tuple[DNF, frozenset]], write: bool, kind: str,
               allow: tuple[str, ...]) -> tuple[str, list[str], int | None] | None:
        best: tuple[str, list[str], int | None] | None = None
        if "guards" in self.e.ablate:  # no dominance: a binding check anywhere in the handler counts
            checks = [classify(scope, scope.cfg.nodes[b].ast, t) for b in scope.branches for t in (True, False)]  # type: ignore[arg-type]
            checks += [scope.call_allow(c) for calls in scope.calls_at().values() for c in calls]
            if any(binds(d, allow, kind) for check in checks for d in check):
                return None
        for condition, oids in conds:
            failing = [d for d in condition if not binds(d, allow, kind, oids)]
            if not failing or ("dnf" in self.e.ablate and any(
                    binds(frozenset({replace(a, positive=True, oids=())}), allow, kind) for d in condition for a in d)):
                continue
            atoms = [a for d in failing for a in d]
            late = None
            if any(a.kind == "OPAQUE" for a in atoms):
                label = "OPAQUE"
            elif write and (late := self._late(scope, node_id, kind, allow, oids)) is not None:
                label = "LATE"
            elif any(a.kind == "AUTHN" and a.positive for a in atoms):
                label = "AUTHN_ONLY"
            else:
                label = "UNBOUND"
            if best is None or _RANK[label] < _RANK[best[0]]:
                best = (label, sorted(render(d) for d in failing), late)
        return best

    def _late(self, scope: Scope, sink: int, kind: str, allow: tuple[str, ...], oids: frozenset) -> int | None:
        """A binding check reached on every path after the sink: the write-before-check pattern."""
        dom = scope.dom
        for b in sorted(scope.branches):
            if b == sink or not dom.post_dominates(b, sink) or dom.dominates(b, sink):
                continue
            for label, other in (("T", "F"), ("F", "T")):
                condition = classify(scope, scope.cfg.nodes[b].ast, label == "T")  # type: ignore[arg-type]
                denied = scope.region(b, other)
                exits = [a for a, _ in scope._exits() if a in denied and not scope.deny_return(a)]
                if condition and all(binds(d, allow, kind, oids) for d in condition) and not exits:
                    return scope.cfg.nodes[b].line
        return None

    def _finding(self, scope: Scope, route: Route, op: Operation | None, kind: str, stmt: ast.stmt, oids: set,
                 bound: dict[str, Tags], label: str, leaky: list[str], late: int | None) -> Finding:
        fn = scope.fn
        node: Any = fn.node
        function = kind == "function"
        rule_id = f"authz.{'bfla' if function else 'bola'}.{label.lower()}"
        flow = [
            Step(scope.file, a.lineno, a.col_offset, "source", text(a), f"path parameter {a.arg} → OBJ_REF")
            for a in _params(node) if ("objref",) in bound.get(a.arg, ())
        ]
        flow += [self.fetch_steps[oid] for oid in sorted(oids) if oid in self.fetch_steps]
        sink = "response body" if isinstance(stmt, ast.Return) else "write to shared state"
        flow.append(Step(scope.file, stmt.lineno, stmt.col_offset, "sink", text(stmt), f"{sink} ({kind})"))
        if late is not None:
            flow.append(Step(scope.file, late, 0, "guard", "", "binding check after the write"))
            hint = f"Move the check at line {late} above the write at line {stmt.lineno}."
        else:
            hint = _HINTS[label]
        approved = bool(self.policy and self.policy.approved_by and op is not None)
        identity = [rule_id, fn.qualname, text(stmt), label]
        return Finding(
            rule_id=rule_id,
            kind=Kind.UNBOUND_OBJ,
            cwe=285 if function else 639,
            severity="HIGH",
            confidence="HIGH" if approved and label != "OPAQUE" else "MEDIUM",
            endpoint=f"{route.method} {route.path}",
            function=fn.qualname,
            path=scope.file,
            line=stmt.lineno,
            flow=tuple(flow),
            fix_hint=hint,
            fingerprint=hashlib.sha256(json.dumps(identity).encode()).hexdigest(),
            label=label,
            leaky=tuple(leaky),
        )
