"""Statement-level CFG builder (plan §6.3).

Nodes are simple statements plus branch, loop-header, handler, case and with-exit
nodes. Conditional expressions and comprehensions are lowered into branch / loop
nodes so their tests become path conditions. Edge labels: "T"/"F" on branch, loop
and case nodes, "exc" for exceptional flow, "" otherwise.

`finally` is one copy of its body: every path into it (normal, return, raise,
break, continue) joins there, and every pending jump leaves from its end.
Implicit exceptions are modeled only inside `try` bodies (an edge from each node
to the enclosing handlers); elsewhere only `raise` and `assert` reach the
exceptional exit.
"""

import ast
from dataclasses import dataclass, field

ENTRY, EXIT, RAISE = 0, 1, 2
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_LOWERED = (ast.IfExp, *_COMPREHENSIONS)
_CATCH_ALL = frozenset({"Exception", "BaseException"})

Preds = list[tuple[int, str]]


@dataclass(slots=True)
class Node:
    id: int
    kind: str  # entry exit raise stmt branch loop handler case with_exit expr
    ast: ast.AST | None
    line: int
    col: int


@dataclass(slots=True)
class CFG:
    nodes: list[Node] = field(default_factory=list)
    edges: list[tuple[int, int, str]] = field(default_factory=list)

    def successors(self) -> list[list[int]]:
        succ: list[list[int]] = [[] for _ in self.nodes]
        for a, b, _ in self.edges:
            succ[a].append(b)
        return succ


def _lowerable(node: ast.AST) -> bool:
    todo = [node]
    while todo:
        current = todo.pop()
        if isinstance(current, _LOWERED):
            return True
        if not isinstance(current, ast.Lambda):
            todo.extend(ast.iter_child_nodes(current))
    return False


def _catch_all(handler: ast.ExceptHandler) -> bool:
    return handler.type is None or (isinstance(handler.type, ast.Name) and handler.type.id in _CATCH_ALL)


def _irrefutable(case: ast.match_case) -> bool:
    return case.guard is None and isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None


class _Builder:
    def __init__(self) -> None:
        self.cfg = CFG()
        # ("loop", header, breaks) | ("try", handler_ids, catch_all) | ("finally", pending)
        self.frames: list[tuple] = []
        for kind in ("entry", "exit", "raise"):
            self.cfg.nodes.append(Node(len(self.cfg.nodes), kind, None, 0, 0))

    def link(self, preds: Preds, target: int) -> None:
        self.cfg.edges.extend((src, target, label) for src, label in preds)

    def node(self, kind: str, tree: ast.AST, preds: Preds, anchor: ast.AST | None = None) -> int:
        anchor = anchor or tree
        new = len(self.cfg.nodes)
        self.cfg.nodes.append(Node(new, kind, tree, getattr(anchor, "lineno", 0), getattr(anchor, "col_offset", 0)))
        self.link(preds, new)
        if kind not in ("handler", "with_exit"):
            for frame in reversed(self.frames):
                if frame[0] == "try":
                    for handler in frame[1]:
                        self.link([(new, "exc")], handler)
                    if frame[2]:
                        break
        return new

    def jump(self, kind: str, preds: Preds) -> None:
        if kind == "raise":
            preds = [(src, label or "exc") for src, label in preds]
        for frame in reversed(self.frames):
            if frame[0] == "finally":
                frame[1].append((kind, preds))
                return
            if frame[0] == "loop" and kind == "break":
                frame[2].extend(preds)
                return
            if frame[0] == "loop" and kind == "continue":
                self.link(preds, frame[1])
                return
            if frame[0] == "try" and kind == "raise":
                for handler in frame[1]:
                    self.link(preds, handler)
                if frame[2]:
                    return
        self.link(preds, EXIT if kind == "return" else RAISE)

    def block(self, stmts: list[ast.stmt], preds: Preds) -> Preds:
        for stmt in stmts:
            preds = self.stmt(stmt, preds)
        return preds

    def loop(self, header: int, body: list[ast.stmt], orelse: list[ast.stmt]) -> Preds:
        breaks: Preds = []
        self.frames.append(("loop", header, breaks))
        self.link(self.block(body, [(header, "T")]), header)
        self.frames.pop()
        return self.block(orelse, [(header, "F")]) + breaks

    def stmt(self, s: ast.stmt, preds: Preds) -> Preds:
        if isinstance(s, ast.If):
            branch = self.node("branch", s.test, self.lower(s.test, preds))
            return self.block(s.body, [(branch, "T")]) + self.block(s.orelse, [(branch, "F")])
        if isinstance(s, ast.While):
            return self.loop(self.node("branch", s.test, self.lower(s.test, preds)), s.body, s.orelse)
        if isinstance(s, (ast.For, ast.AsyncFor)):
            return self.loop(self.node("loop", s, self.lower(s.iter, preds)), s.body, s.orelse)
        if isinstance(s, (ast.Try, ast.TryStar)):
            return self.try_(s, preds)
        if isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                preds = self.lower(item.context_expr, preds)
            out = self.block(s.body, [(self.node("stmt", s, preds), "")])
            return [(self.node("with_exit", s, out), "")] if out else []
        if isinstance(s, ast.Match):
            return self.match(s, preds)
        if isinstance(s, ast.Assert):
            branch = self.node("branch", s.test, self.lower(s.test, preds))
            self.jump("raise", [(branch, "F")])
            return [(branch, "T")]
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return [(self.node("stmt", s, preds), "")]
        new = self.node("stmt", s, self.lower(s, preds))
        jump = {ast.Return: "return", ast.Raise: "raise", ast.Break: "break", ast.Continue: "continue"}.get(type(s))
        if jump:
            self.jump(jump, [(new, "")])
            return []
        return [(new, "")]

    def try_(self, s: ast.Try | ast.TryStar, preds: Preds) -> Preds:
        pending: list[tuple[str, Preds]] = []
        if s.finalbody:
            self.frames.append(("finally", pending))
        handlers = [self.node("handler", h, []) for h in s.handlers]
        if handlers:
            self.frames.append(("try", handlers, any(_catch_all(h) for h in s.handlers)))
        out = self.block(s.body, preds)
        if handlers:
            self.frames.pop()
        out = self.block(s.orelse, out)
        for handler, node in zip(s.handlers, handlers):
            out += self.block(handler.body, [(node, "")])
        if not s.finalbody:
            return out
        self.frames.pop()
        end = self.block(s.finalbody, out + [p for _, jumped in pending for p in jumped])
        for kind, _ in pending:
            self.jump(kind, end)
        return end if out else []

    def match(self, s: ast.Match, preds: Preds) -> Preds:
        previous: Preds = [(self.node("stmt", s, self.lower(s.subject, preds)), "")]
        out: Preds = []
        for case in s.cases:
            node = self.node("case", case, previous, anchor=case.pattern)
            body: Preds = [(node, "T")]
            previous = [] if _irrefutable(case) else [(node, "F")]
            if case.guard is not None:
                guard = self.node("branch", case.guard, body)
                body = [(guard, "T")]
                previous.append((guard, "F"))
            out += self.block(case.body, body)
        return out + previous

    def lower(self, expr: ast.AST, preds: Preds) -> Preds:
        if not _lowerable(expr):
            return preds
        if isinstance(expr, ast.IfExp):
            branch = self.node("branch", expr.test, self.lower(expr.test, preds))
            taken = self.node("expr", expr.body, self.lower(expr.body, [(branch, "T")]))
            other = self.node("expr", expr.orelse, self.lower(expr.orelse, [(branch, "F")]))
            return [(taken, ""), (other, "")]
        if isinstance(expr, _COMPREHENSIONS):
            return self.comprehension(expr, preds)
        for child in ast.iter_child_nodes(expr):
            preds = self.lower(child, preds)
        return preds

    def comprehension(self, expr: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp, preds: Preds) -> Preds:
        current = preds
        headers: list[int] = []
        for generator in expr.generators:
            header = self.node("loop", generator, self.lower(generator.iter, current), anchor=generator.iter)
            if headers:
                self.link([(header, "F")], headers[-1])
            headers.append(header)
            current = [(header, "T")]
            for condition in generator.ifs:
                branch = self.node("branch", condition, self.lower(condition, current))
                self.link([(branch, "F")], header)
                current = [(branch, "T")]
        values = [expr.key, expr.value] if isinstance(expr, ast.DictComp) else [expr.elt]
        for value in values:
            current = [(self.node("expr", value, self.lower(value, current)), "")]
        self.link(current, headers[-1])
        return [(headers[0], "F")]


def build_cfg(code: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> CFG:
    """CFG of one code unit; nested functions, lambdas and class bodies' methods are separate units."""
    builder = _Builder()
    if isinstance(code, ast.Lambda):
        out: Preds = [(builder.node("expr", code.body, builder.lower(code.body, [(ENTRY, "")])), "")]
    else:
        out = builder.block(code.body, [(ENTRY, "")])
    builder.link(out, EXIT)
    builder.cfg.edges = reachable_edges(sorted(set(builder.cfg.edges)))
    return builder.cfg


def reachable_edges(edges: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Edges whose source is reachable from ENTRY; unreachable nodes stay in the node list, disconnected."""
    succ: dict[int, list[int]] = {}
    for a, b, _ in edges:
        succ.setdefault(a, []).append(b)
    reachable = {ENTRY}
    todo = [ENTRY]
    while todo:
        for nxt in succ.get(todo.pop(), ()):
            if nxt not in reachable:
                reachable.add(nxt)
                todo.append(nxt)
    return [edge for edge in edges if edge[0] in reachable]
