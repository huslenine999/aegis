"""Principal sources (plan §7.1): configured expressions are matched by shape, ignoring call arguments."""

import ast
from collections.abc import Iterable

Shape = object


def shape(expr: ast.AST) -> Shape | None:
    """`actor_for(request, required=True)` and `actor_for(request)` share the shape ("call", "actor_for")."""
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Call):
        inner = shape(expr.func)
        return None if inner is None else ("call", inner)
    if isinstance(expr, ast.Attribute):
        inner = shape(expr.value)
        return None if inner is None else (inner, expr.attr)
    if isinstance(expr, ast.Subscript):
        inner = shape(expr.value)
        return None if inner is None else ("sub", inner, ast.unparse(expr.slice))
    return None


def source_shapes(exprs: Iterable[str]) -> frozenset[Shape]:
    out = set()
    for source in exprs:
        try:
            found = shape(ast.parse(source, mode="eval").body)
        except SyntaxError as exc:
            raise ValueError(f"principal source {source!r} is not an expression") from exc
        if found is None:
            raise ValueError(f"principal source {source!r} must be a name, attribute, call or subscript")
        out.add(found)
    return frozenset(out)
