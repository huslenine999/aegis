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
from typing import Any

from app.taint.callgraph import Function, _params, own_nodes
from app.taint.cfg import CFG, EXIT, RAISE, build_cfg, reachable_edges
from app.taint.consts import UNKNOWN, assumption_lookup, evaluate, prune
from app.taint.dominance import Dominance
from app.taint.guards import DNF, FALSE, TRUE, Atom, Vocab, binds, classify, conj, disj, lit, render, text
from app.taint.model import Finding, Kind, Route, Step
from app.taint.policy import AuthzPolicy, Operation, normalize_path
from app.taint.principal import shape, source_shapes

MAX_INLINE = 4
_ROUNDS = 4
_RANK = {"UNBOUND": 0, "AUTHN_ONLY": 1, "LATE": 2, "OPAQUE": 3}
_PATH_PARAM = re.compile(r"\{(\w+)\}")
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
        base = assumption_lookup(az.cg, fn, az.e.config.assume)

        def lookup(expr: ast.expr) -> object:
            if isinstance(expr, ast.Name) and expr.id in consts and az.cg.defining_scope(fn, expr.id) is fn:
                return consts[expr.id]
            return base(expr)

        self.lookup = lookup
        self.cfg = self._cut_noreturn(prune(build_cfg(fn.node), lookup))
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

    def calls_at(self) -> dict[int, list[ast.Call]]:
        if self._calls is None:
            self._calls = {}
            for call in own_nodes(self.fn.node):
                if isinstance(call, ast.Call) and id(call) in self.node_of:
                    target = self.cg.resolve(self.fn, call.func)[0]
                    if target in self.cg.functions:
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
        return isinstance(expr, (ast.Call, ast.Subscript)) and shape(expr) in az.shapes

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
        target = self.cg.resolve(self.fn, call.func)[0]
        if target not in self.cg.functions or target.endswith(".__init__"):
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
            params = self.tags(call.args[1], False) if len(call.args) > 1 else EMPTY
            sql = self.const(call.args[0])
            if _principal(params) and isinstance(sql, str) and any(
                re.search(rf"\b{re.escape(f)}\s*=\s*(\?|%s|%\(\w+\)s|:\w+)", sql, re.IGNORECASE) for f in self.vocab.owner_fields
            ):
                return EMPTY
            found = self._keyed(expr, [("sql", params)] if params else [], collection=collection)
            if found:
                return found
        return None

    def _keyed(self, expr: ast.expr, predicates: list[tuple[str, Tags]], collection: bool = False) -> Tags | None:
        if any(_principal(t) and column in self.vocab.owner_fields for column, t in predicates):
            return EMPTY  # SCOPED
        if predicates and all(_principal(t) for _, t in predicates):
            return EMPTY  # SELF
        if not collection and not any(("objref",) in t for _, t in predicates):
            return None
        oid = (self.file, getattr(expr, "lineno", 0), getattr(expr, "col_offset", 0))
        note = "unscoped collection fetch → UNBOUND_OBJ elements" if collection else "fetch by OBJ_REF → UNBOUND_OBJ"
        self.az.fetch_steps.setdefault(oid, Step(*oid, "fetch", text(expr), note))
        return frozenset({("coll" if collection else "obj", oid)})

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
        target = self.cg.resolve(self.fn, call.func)[0]
        if target in self.cg.functions and not target.endswith(".__init__"):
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

    def call_allow(self, call: ast.Call) -> DNF:
        target = self.cg.resolve(self.fn, call.func)[0]
        callee = self.callee(call, target, self.principal(call)) if target in self.cg.functions else None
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
            candidates += [k.value for k in value.keywords if k.arg in ("status", "status_code")]
            if len(value.args) > 1 and text(value.func).endswith("Response"):
                candidates.append(value.args[1])
        return any(self.const(c) in statuses for c in candidates)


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
        self.scopes: dict[tuple, Scope | None] = {}
        self.fetch_steps: dict[tuple[str, int, int], Step] = {}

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

    def analyze(self) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for route in self.e.routes:
            op = self.policy.match(route.method, route.path) if self.policy else None
            if op is not None and (op.internal or op.op == "none" or op.enforced_externally):
                continue
            fn = self.cg.functions.get(route.handler)
            if fn is None or not isinstance(fn.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for finding in self._handler(fn, route, op):
                findings.setdefault(finding.fingerprint, finding)
        return list(findings.values())

    def _handler(self, fn: Function, route: Route, op: Operation | None) -> Iterator[Finding]:
        kind = op.op if op else {"GET": "read", "HEAD": "read", "DELETE": "delete"}.get(route.method, "write")
        allow = op.allow if op else (("owner", "admin", "public") if kind == "read" else ("owner", "admin"))
        vocab = self.vocab(op)
        node: Any = fn.node
        refs = set(_PATH_PARAM.findall(normalize_path(route.path)))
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
        scope = self.scope(fn, bound, {}, False, vocab, 0)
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
                if kind == "function":
                    conds, oids = [scope.cond(node_id)], set()
                else:
                    data = [
                        t for t in scope.tags(stmt.value)
                        if t[0] == "data" and not (op and t[2] in op.otherwise_fields)
                    ]
                    conds = [conj(scope.cond(node_id), *(scope.cond(m) for m in sorted(t[3]) if m != node_id)) for t in data]
                    oids = {t[1] for t in data}
            elif self._write(scope, stmt, declared, kind == "function"):
                write = True
                conds = [scope.cond(node_id)]
                oids = {t[1] for n in _walk(stmt) if isinstance(n, ast.Name) for t in scope.env.get(n.id, EMPTY) if t[0] in ("obj", "coll", "data")}
            else:
                continue
            verdict = self._label(scope, node_id, [conj(start, c) for c in conds], write, kind, allow)
            if verdict:
                yield self._finding(scope, route, op, kind, stmt, oids, bound, *verdict)

    def _write(self, scope: Scope, stmt: ast.stmt, declared: set[str], function: bool) -> bool:
        """A side effect on shared state: a nonlocal / global rebinding, a store into a non-local
        container or into a fetched object, `session.delete(obj)` / `obj.delete()`."""
        def touches(expr: ast.AST) -> bool:
            names = [n.id for n in _walk(expr) if isinstance(n, ast.Name)]
            return any(t[0] in OBJ_KINDS for name in names for t in scope.env.get(name, EMPTY))

        def holds_object(expr: ast.expr) -> bool:
            return any(t[0] == "obj" for t in scope.tags(expr, False))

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
            if method in self.e.models.fetches["deletes"]:
                return holds_object(receiver) or any(holds_object(a) for a in call.args)
            return False
        hit = any(
            (isinstance(t, ast.Name) and t.id in declared)
            or (isinstance(t, (ast.Subscript, ast.Attribute)) and (scope.store(t.value) or holds_object(t.value)))
            for t in targets
        )
        return hit and (function or touches(stmt))

    def _label(self, scope: Scope, node_id: int, conds: list[DNF], write: bool, kind: str,
               allow: tuple[str, ...]) -> tuple[str, list[str], int | None] | None:
        best: tuple[str, list[str], int | None] | None = None
        for condition in conds:
            failing = [d for d in condition if not binds(d, allow, kind)]
            if not failing:
                continue
            atoms = [a for d in failing for a in d]
            late = None
            if any(a.kind == "OPAQUE" for a in atoms):
                label = "OPAQUE"
            elif write and (late := self._late(scope, node_id, kind, allow)) is not None:
                label = "LATE"
            elif any(a.kind == "AUTHN" and a.positive for a in atoms):
                label = "AUTHN_ONLY"
            else:
                label = "UNBOUND"
            if best is None or _RANK[label] < _RANK[best[0]]:
                best = (label, sorted(render(d) for d in failing), late)
        return best

    def _late(self, scope: Scope, sink: int, kind: str, allow: tuple[str, ...]) -> int | None:
        """A binding check reached on every path after the sink: the write-before-check pattern."""
        dom = scope.dom
        for b in sorted(scope.branches):
            if b == sink or not dom.post_dominates(b, sink) or dom.dominates(b, sink):
                continue
            for label, other in (("T", "F"), ("F", "T")):
                condition = classify(scope, scope.cfg.nodes[b].ast, label == "T")  # type: ignore[arg-type]
                denied = scope.region(b, other)
                exits = [a for a, _ in scope._exits() if a in denied and not scope.deny_return(a)]
                if condition and all(binds(d, allow, kind) for d in condition) and not exits:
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
