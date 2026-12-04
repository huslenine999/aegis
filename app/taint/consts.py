"""Constant evaluation, taint.assume assumptions, branch pruning (plan §6.5)."""

import ast
import operator
from collections.abc import Callable, Mapping
from typing import Any, Final

from app.taint.callgraph import CallGraph, Function
from app.taint.cfg import CFG, ENTRY, reachable_edges

_MAX_TEXT = 10_000
_MAX_HOPS = 8


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN: Final = _Unknown()
Lookup = Callable[[ast.expr], object]

_COMPARE = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
    ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
    ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
}
_BINARY = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Mod: operator.mod}
_UNARY: dict[type, Callable[[Any], object]] = {ast.Not: operator.not_, ast.USub: operator.neg, ast.UAdd: operator.pos}
_CASTS = {"int": int, "str": str, "bool": bool, "float": float}


def _small(value: object) -> bool:
    return not isinstance(value, (str, bytes, tuple, list)) or len(value) <= _MAX_TEXT


def evaluate(expr: ast.expr, lookup: Lookup) -> object:
    """Value of `expr` if it is constant under `lookup` (for names and attributes), else UNKNOWN."""
    try:
        return _evaluate(expr, lookup)
    except Exception:  # hostile or odd input: overflow, type errors, deep nesting
        return UNKNOWN


def _evaluate(expr: ast.expr, lookup: Lookup) -> object:
    if isinstance(expr, ast.Constant):
        return expr.value
    if isinstance(expr, (ast.Name, ast.Attribute)):
        return lookup(expr)
    if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
        items = [_evaluate(e, lookup) for e in expr.elts]
        if any(i is UNKNOWN for i in items):
            return UNKNOWN
        return frozenset(items) if isinstance(expr, ast.Set) else tuple(items)
    if isinstance(expr, ast.UnaryOp) and type(expr.op) in _UNARY:
        value = _evaluate(expr.operand, lookup)
        return UNKNOWN if value is UNKNOWN else _UNARY[type(expr.op)](value)
    if isinstance(expr, ast.BoolOp):
        return _bool_op(expr, lookup)
    if isinstance(expr, ast.Compare):
        left = _evaluate(expr.left, lookup)
        result: object = True
        for op, right_expr in zip(expr.ops, expr.comparators):
            right = _evaluate(right_expr, lookup)
            if left is UNKNOWN or right is UNKNOWN:
                result = UNKNOWN
            elif not _COMPARE[type(op)](left, right):
                return False
            left = right
        return result
    if isinstance(expr, ast.BinOp) and type(expr.op) in _BINARY:
        left, right = _evaluate(expr.left, lookup), _evaluate(expr.right, lookup)
        if left is UNKNOWN or right is UNKNOWN:
            return UNKNOWN
        if isinstance(expr.op, ast.Mult) and any(isinstance(v, int) and abs(v) > _MAX_TEXT for v in (left, right)):
            return UNKNOWN
        value = _BINARY[type(expr.op)](left, right)
        return value if _small(value) else UNKNOWN
    if isinstance(expr, ast.Subscript):
        container, index = _evaluate(expr.value, lookup), _evaluate(expr.slice, lookup)
        if isinstance(container, (str, bytes, tuple)) and isinstance(index, int):
            return container[index]
        return UNKNOWN
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in _CASTS:
        if len(expr.args) != 1 or expr.keywords:
            return UNKNOWN
        value = _evaluate(expr.args[0], lookup)
        return UNKNOWN if value is UNKNOWN else _CASTS[expr.func.id](value)
    if isinstance(expr, ast.IfExp):
        test = _evaluate(expr.test, lookup)
        return UNKNOWN if test is UNKNOWN else _evaluate(expr.body if test else expr.orelse, lookup)
    if isinstance(expr, ast.JoinedStr):
        parts = []
        for part in expr.values:
            if isinstance(part, ast.FormattedValue):
                if part.conversion != -1 or part.format_spec is not None:
                    return UNKNOWN
                part_value = _evaluate(part.value, lookup)
                if part_value is UNKNOWN:
                    return UNKNOWN
                parts.append(str(part_value))
            else:
                parts.append(str(_evaluate(part, lookup)))
        text = "".join(parts)
        return text if _small(text) else UNKNOWN
    return UNKNOWN


def _bool_op(expr: ast.BoolOp, lookup: Lookup) -> object:
    """Short-circuit with unknown operands; only the truthiness of the result is exact."""
    conjunction = isinstance(expr.op, ast.And)
    unknown = False
    value: object = None
    for operand in expr.values:
        value = _evaluate(operand, lookup)
        if value is UNKNOWN:
            unknown = True
        elif bool(value) != conjunction:
            return value
    return UNKNOWN if unknown else value


def assumption_lookup(cg: CallGraph, fn: Function, assume: Mapping[str, object]) -> Lookup:
    """Names inside `fn`: `taint.assume` first, then module globals assigned exactly once to a constant.

    Assumption keys are fully qualified (`app.vuln`, `app.bac_lab.create_bac_app.mode`) or bare
    names, which match only parameters and closure variables (never module globals).
    """

    def lookup(expr: ast.expr, scope: Function = fn, hops: int = 0) -> object:
        qual = cg.qualify(scope, expr)
        if qual is None:
            return UNKNOWN
        for key in (qual, qual.replace(".<locals>.", ".")):
            if key in assume:
                return assume[key]
        if isinstance(expr, ast.Name):
            owner = cg.defining_scope(scope, expr.id)
            if owner is not None and owner.parent is not None:
                return assume.get(expr.id, UNKNOWN)
        if qual in cg.values and hops < _MAX_HOPS:
            owner_fn, value = cg.values[qual]
            if owner_fn.parent is None and qual.rpartition(".")[0] == owner_fn.qualname:
                return evaluate(value, lambda e: lookup(e, owner_fn, hops + 1))
        return UNKNOWN

    return lookup


def prune(cfg: CFG, lookup: Lookup, local: frozenset[str] = frozenset()) -> CFG:
    """Drop branch / case edges that are impossible, then every edge out of an unreachable node.

    A name in `local` that `lookup` does not know is constant at a node when every assignment
    reaching it is a plain `name = <constant>` with one value (§6.5 local constants).
    """
    preds: dict[int, list[tuple[int, str]]] = {}
    for a, b, label in cfg.edges:
        preds.setdefault(b, []).append((a, label))
    cache: dict[tuple[int, str], object] = {}

    def at(node_id: int, hops: int = 0) -> Lookup:
        def find(expr: ast.expr) -> object:
            value = lookup(expr)
            if value is UNKNOWN and isinstance(expr, ast.Name) and expr.id in local and hops < _MAX_HOPS:
                key = (node_id, expr.id)
                if key not in cache:
                    cache[key] = _reaching(cfg, preds, node_id, expr.id, lambda n: at(n, hops + 1))
                return cache[key]
            return value
        return find

    matches = {id(case): node for node in cfg.nodes if isinstance(node.ast, ast.Match) for case in node.ast.cases}
    dead = set()
    for node in cfg.nodes:
        value: object = UNKNOWN
        if node.kind == "branch" and isinstance(node.ast, ast.expr):
            value = evaluate(node.ast, at(node.id))
        elif node.kind == "case" and id(node.ast) in matches:
            match = matches[id(node.ast)]
            value = _case(node.ast.pattern, evaluate(match.ast.subject, at(match.id)))  # type: ignore[union-attr]
        if value is not UNKNOWN:
            dead.add((node.id, "F" if value else "T"))
    return CFG(cfg.nodes, reachable_edges([(a, b, label) for a, b, label in cfg.edges if (a, label) not in dead]))


def _reaching(cfg: CFG, preds: dict[int, list[tuple[int, str]]], start: int, name: str, at: Callable[[int], Lookup]) -> object:
    values: list[object] = []
    seen = {start}
    todo = list(preds.get(start, ()))
    while todo:
        node_id, label = todo.pop()
        node = cfg.nodes[node_id]
        if node_id == ENTRY:
            return UNKNOWN
        if _stores(node.ast, name):
            s = node.ast
            if label == "exc" or not (node.kind == "stmt" and isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None
                                      and [ast.unparse(t) for t in (s.targets if isinstance(s, ast.Assign) else [s.target])] == [name]):
                return UNKNOWN
            values.append(evaluate(s.value, at(node_id)))
            if values[-1] is UNKNOWN or values[-1] != values[0] or type(values[-1]) is not type(values[0]):
                return UNKNOWN
        elif node_id not in seen:
            seen.add(node_id)
            todo.extend(preds.get(node_id, ()))
    return values[0] if values else UNKNOWN


def _stores(tree: ast.AST | None, name: str) -> bool:
    for n in ast.walk(tree) if tree is not None else ():
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) and n.id == name:
            return True
        if isinstance(n, ast.alias) and (n.asname or n.name).partition(".")[0] == name:
            return True
        if not isinstance(n, ast.alias) and name in (getattr(n, "name", None), getattr(n, "rest", None)):
            return True
    return False


def _case(pattern: ast.pattern, subject: object) -> object:
    """Whether a literal case pattern matches a constant subject, or UNKNOWN."""
    if subject is UNKNOWN:
        return UNKNOWN
    if isinstance(pattern, ast.MatchValue):
        value = evaluate(pattern.value, lambda _e: UNKNOWN)
        return value == subject if type(value) is type(subject) else UNKNOWN
    if isinstance(pattern, ast.MatchSingleton):
        return pattern.value is subject
    if isinstance(pattern, ast.MatchOr):
        results = [_case(p, subject) for p in pattern.patterns]
        return True if any(r is True for r in results) else UNKNOWN if UNKNOWN in results else False
    return UNKNOWN
