"""Conditions → authorization atoms → DNF, and the binding rule (plan §3.5, §7.2).

A condition is classified where it is used: `classify(scope, test, truth)` gives the
DNF under which `test` evaluates to `truth`. Negation is pushed to the atoms (De
Morgan), set literals expand into disjunctions, calls to analyzed helpers substitute
the helper's own return condition (the scope does that). Atoms keep their polarity;
only positive REL / ROLE / PUBLIC atoms (and AUTHN when the policy allows any
authenticated caller) bind.

Value tags (`scope.tags`) are tuples: ("principal", field), ("objref",), ("obj", oid),
("coll", oid), ("field", oid, name), ("data", oid, name, nodes).
"""

import ast
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from app.taint.consts import UNKNOWN

MAX_DISJUNCTS = 64
MAX_DEPTH = 8
_TEXT = 80


@dataclass(frozen=True, slots=True, order=True)
class Atom:
    kind: str  # REL ROLE PUBLIC AUTHN OTHER OPAQUE
    text: str
    positive: bool = True
    role: str = ""
    oids: tuple = ()  # REL: the fetched objects it relates to the principal (empty: unknown, binds any)

    def __str__(self) -> str:
        return f"{'' if self.positive else '¬'}{self.kind}({self.text})"


Conj = frozenset[Atom]
DNF = frozenset[Conj]
TRUE: DNF = frozenset({frozenset()})
FALSE: DNF = frozenset()
CAPPED: DNF = frozenset({frozenset({Atom("OPAQUE", f"more than {MAX_DISJUNCTS} disjuncts")})})


@dataclass(frozen=True, slots=True)
class Vocab:
    """What the policy (or the defaults) says principal and object fields mean."""

    owner_fields: frozenset[str]
    public_flags: frozenset[str]
    role_literals: tuple[tuple[str, object], ...]
    role_fields: tuple[tuple[str, str], ...]
    authn_literals: tuple[object, ...]
    authn_fields: frozenset[str]


class Scope(Protocol):
    vocab: Vocab

    def const(self, expr: ast.expr) -> object: ...
    def tags(self, expr: ast.AST | None, stamp: bool = True) -> frozenset[tuple]: ...
    def assigned(self, name: str) -> ast.expr | None: ...
    def call_condition(self, call: ast.Call, truth: bool, depth: int) -> DNF: ...


def lit(atom: Atom) -> DNF:
    return frozenset({frozenset({atom})})


def _minimal(conjs: Iterable[Conj]) -> DNF:
    every = set(conjs)
    out = frozenset(c for c in every if not any(o < c for o in every))
    return CAPPED if len(out) > MAX_DISJUNCTS else out


def _consistent(c: Conj) -> bool:
    seen: dict[tuple[str, str, str], bool] = {}
    return all(seen.setdefault((a.kind, a.text, a.role), a.positive) == a.positive for a in c)


def disj(*parts: DNF) -> DNF:
    return _minimal(c for part in parts for c in part)


def conj(*parts: DNF) -> DNF:
    acc: DNF = TRUE
    for part in parts:
        acc = _minimal(a | b for a in acc for b in part if _consistent(a | b))
        if not acc:
            break
    return acc


def binds(c: Conj, allow: Iterable[str], op: str, oids: Iterable = ()) -> bool:
    """`c` binds the sink; a REL atom binds only the sink's own objects `oids` (any, when either is unknown)."""
    allow, oids = frozenset(allow), frozenset(oids)
    if "any" in allow:
        return True
    return any(
        a.positive and (
            (a.kind == "REL" and "owner" in allow and (not a.oids or not oids or bool(oids & set(a.oids)))) or (a.kind == "ROLE" and a.role in allow)
            or (a.kind == "PUBLIC" and "public" in allow and op in ("read", "list"))
            or (a.kind == "AUTHN" and "authenticated" in allow)
        )
        for a in c
    )


def render(c: Conj) -> str:
    return " ∧ ".join(str(a) for a in sorted(c)) or "TRUE"


def text(expr: ast.AST) -> str:
    try:
        out = ast.unparse(expr)
    except (ValueError, RecursionError):
        return "?"
    return out if len(out) <= _TEXT else out[: _TEXT - 1] + "…"


def _principal(tags: frozenset[tuple]) -> bool:
    return any(t[0] == "principal" for t in tags)


def _object(tags: frozenset[tuple]) -> bool:
    return any(t[0] in ("obj", "field") for t in tags)


def _oids(tags: frozenset[tuple]) -> tuple:
    return tuple(sorted({t[1] for t in tags if t[0] in ("obj", "field")}))


def _owner(tags: frozenset[tuple], v: Vocab) -> bool:
    return any(t[0] == "obj" or (t[0] == "field" and t[2] in v.owner_fields) for t in tags)


def _public(tags: frozenset[tuple], v: Vocab) -> bool:
    return any(t[0] == "field" and t[2] in v.public_flags for t in tags)


def classify(scope: Scope, expr: ast.expr, truth: bool, depth: int = 0) -> DNF:
    """DNF of atoms under which `expr` evaluates to `truth`."""
    value = scope.const(expr)
    if value is not UNKNOWN:
        try:
            return TRUE if bool(value) == truth else FALSE
        except Exception:  # odd constant objects
            pass
    if depth > MAX_DEPTH:
        return lit(Atom("OPAQUE", text(expr), truth))
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return classify(scope, expr.operand, not truth, depth + 1)
    if isinstance(expr, ast.BoolOp):
        parts = [classify(scope, v, truth, depth + 1) for v in expr.values]
        return conj(*parts) if isinstance(expr.op, ast.And) == truth else disj(*parts)
    if isinstance(expr, ast.NamedExpr):
        return classify(scope, expr.value, truth, depth + 1)
    if isinstance(expr, ast.Name):
        assigned = scope.assigned(expr.id)
        if assigned is not None:
            return classify(scope, assigned, truth, depth + 1)
    if isinstance(expr, ast.Call):
        return scope.call_condition(expr, truth, depth + 1)
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1:
        return _compare(scope, expr, truth)
    return lit(_truthy(scope, expr, truth))


def _compare(scope: Scope, expr: ast.Compare, truth: bool) -> DNF:
    left, op, right = expr.left, expr.ops[0], expr.comparators[0]
    if isinstance(op, (ast.In, ast.NotIn)):
        holds = truth == isinstance(op, ast.In)
        if isinstance(right, (ast.Set, ast.List, ast.Tuple)) and not any(isinstance(e, ast.Starred) for e in right.elts):
            parts = [lit(_equal(scope, left, element, holds)) for element in right.elts]
            return disj(*parts) if holds else conj(*parts)
        lt, rt = scope.tags(left, False), scope.tags(right, False)
        related = (_principal(lt) and _object(rt)) or (_object(lt) and _principal(rt))
        return lit(Atom("REL" if related else "OTHER", f"{text(left)} in {text(right)}", holds, oids=_oids(lt | rt)))
    if isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
        return lit(_equal(scope, left, right, truth == isinstance(op, (ast.Eq, ast.Is))))
    return lit(Atom("OTHER", text(expr), truth))


def _equal(scope: Scope, a: ast.expr, b: ast.expr, holds: bool) -> Atom:
    """Atom for `a == b` being `holds`."""
    v = scope.vocab
    for x, y in ((a, b), (b, a)):
        if not _principal(scope.tags(x, False)):
            continue
        other: Any = scope.const(y)
        if other is not UNKNOWN:
            for role, literal in v.role_literals:
                if other == literal:
                    return Atom("ROLE", f"{text(x)} == {text(y)}", holds, role)
            if other is None or other in v.authn_literals:
                return Atom("AUTHN", f"{text(x)} {'is not' if other is None else '!='} {text(y)}", not holds)
        elif _owner(scope.tags(y, False), v):
            return Atom("REL", f"{text(x)} == {text(y)}", holds, oids=_oids(scope.tags(y, False)))
    for x, y in ((a, b), (b, a)):
        if _public(scope.tags(x, False), v) and scope.const(y) in (True, "public"):
            return Atom("PUBLIC", text(x), holds)
    return Atom("OTHER", f"{text(a)} == {text(b)}", holds)


def _truthy(scope: Scope, expr: ast.expr, truth: bool) -> Atom:
    v = scope.vocab
    tags = scope.tags(expr, False)
    fields = {t[1] for t in tags if t[0] == "principal"}
    for role, name in v.role_fields:
        if name in fields:
            return Atom("ROLE", text(expr), truth, role)
    if fields & ({""} | v.authn_fields):
        return Atom("AUTHN", text(expr), truth)
    return Atom("PUBLIC" if _public(tags, v) else "OTHER", text(expr), truth)
