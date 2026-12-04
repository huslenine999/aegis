"""Call resolution, Tarjan SCC, reverse edges (plan §6.6).

Every code unit is a `Function`: module bodies (qualname = module name), defs,
methods and lambdas, named like Python's `__qualname__` with the module prefix
(`app.bac_lab.create_bac_app.<locals>.rename_document`). Local variables are
qualified the same way (`<scope>.<locals>.<name>`; module globals `<module>.<name>`).
"""

import ast
import builtins
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from app.taint.loader import Module, ModuleIndex

_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_DEFS, ast.Lambda, ast.ClassDef)
_ALIAS_HOPS = 8
Code = ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda


@dataclass(eq=False, slots=True)
class Function:
    qualname: str
    module: Module
    node: Code
    parent: "Function | None"  # lexically enclosing function scope; classes are skipped like Python does
    cls: str | None  # directly enclosing class
    locals: frozenset[str]
    decorators: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Call:
    caller: str
    line: int
    col: int
    callee: str | None
    note: str = ""  # "depends" / "decorator" for synthetic edges; the reason when unresolved


def own_nodes(code: ast.AST) -> Iterator[ast.AST]:
    """Nodes evaluated in `code`'s own scope: nested bodies are skipped, their decorators/defaults/bases are not."""
    todo = _scope_entry(code)
    while todo:
        node = todo.pop()
        yield node
        if isinstance(node, _SCOPES):
            todo.extend(reversed(_outer_parts(node)))
        else:
            todo.extend(reversed(list(ast.iter_child_nodes(node))))


def _scope_entry(code: ast.AST) -> list[ast.AST]:
    if isinstance(code, ast.Lambda):
        return [code.body]
    if isinstance(code, (*_DEFS, ast.ClassDef, ast.Module)):
        return list(reversed(code.body))
    return list(reversed(list(ast.iter_child_nodes(code))))


def _outer_parts(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *node.bases, *node.keywords]
    args = node.args  # type: ignore[attr-defined]
    parts: list[ast.AST] = [*args.defaults, *(d for d in args.kw_defaults if d is not None)]
    if isinstance(node, _DEFS):
        parts = [*node.decorator_list, *parts, *_annotations(node)]
    return parts


def _annotations(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.expr]:
    args = node.args
    every = [*args.posonlyargs, *args.args, *args.kwonlyargs, *(a for a in (args.vararg, args.kwarg) if a)]
    return [a.annotation for a in every if a.annotation is not None]


def _params(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> list[ast.arg]:
    args = node.args
    return [*args.posonlyargs, *args.args, *(a for a in (args.vararg,) if a), *args.kwonlyargs, *(a for a in (args.kwarg,) if a)]


def _locals(code: Code, index: ModuleIndex, module: Module) -> frozenset[str]:
    if isinstance(code, ast.Module):
        return index.defined[module.name]
    names = {a.arg for a in _params(code)}
    declared: set[str] = set()
    for node in own_nodes(code):
        if isinstance(node, (*_DEFS, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            declared.update(node.names)
    return frozenset(names - declared)


def _depends_target(call: ast.Call) -> ast.expr | None:
    return call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "dependency"), None)


@dataclass(slots=True)
class CallGraph:
    index: ModuleIndex
    functions: dict[str, Function] = field(default_factory=dict)
    classes: dict[str, tuple[str, ...]] = field(default_factory=dict)  # class -> qualified bases
    class_nodes: dict[str, tuple[Function, ast.ClassDef]] = field(default_factory=dict)
    values: dict[str, tuple[Function, ast.expr]] = field(default_factory=dict)  # single-assignment locals/globals/class attrs
    calls: list[Call] = field(default_factory=list)
    by_node: dict[ast.AST, Function] = field(default_factory=dict)
    _mro: dict[str, list[str]] = field(default_factory=dict)

    def qualify(self, fn: Function, expr: ast.AST) -> str | None:
        """Fully qualified, re-export-free name of a Name/Attribute chain, or None if it is not one."""
        attrs: list[str] = []
        while isinstance(expr, ast.Attribute):
            attrs.append(expr.attr)
            expr = expr.value
        if not isinstance(expr, ast.Name):
            return None
        scope: Function | None = fn
        root = None
        while scope is not None:
            if expr.id in scope.locals:
                root = f"{scope.qualname}.{expr.id}" if scope.parent is None else f"{scope.qualname}.<locals>.{expr.id}"
                break
            scope = scope.parent
        if root is None:
            root = self.index.imports[fn.module.name].get(expr.id)
        if root is None:
            root = f"builtins.{expr.id}" if hasattr(builtins, expr.id) else None
        if root is None:
            return None
        return self.index.canonical(".".join([root, *reversed(attrs)]))

    def defining_scope(self, fn: Function, name: str) -> Function | None:
        scope: Function | None = fn
        while scope is not None and name not in scope.locals:
            scope = scope.parent
        return scope

    def mro(self, cls: str) -> list[str]:
        """C3 linearization over project classes; cycles and inconsistent hierarchies degrade to DFS order."""
        if cls in self._mro:
            return self._mro[cls]
        self._mro[cls] = [cls]
        bases = [b for b in self.classes.get(cls, ()) if b in self.classes]
        sequences = [list(self.mro(b)) for b in bases] + [bases]
        result = [cls]
        while sequences := [s for s in sequences if s]:
            head = next((s[0] for s in sequences if not any(s[0] in t[1:] for t in sequences)), None)
            if head is None:
                result += [c for s in sequences for c in s if c not in result]
                break
            result.append(head)
            sequences = [s[1:] if s[0] == head else s for s in sequences]
        self._mro[cls] = list(dict.fromkeys(result))
        return self._mro[cls]

    def method(self, cls: str, name: str, *, skip_self: bool = False) -> str | None:
        for owner in self.mro(cls)[1 if skip_self else 0:]:
            if f"{owner}.{name}" in self.functions:
                return f"{owner}.{name}"
        return None

    def resolve(self, fn: Function, expr: ast.AST, depth: int = 0) -> tuple[str | None, str]:
        """The project function `expr` denotes when called, or (None, reason)."""
        if isinstance(expr, ast.Call) and self.qualify(fn, expr.func) == "functools.partial" and expr.args:
            return self.resolve(fn, expr.args[0], depth + 1)
        if isinstance(expr, ast.Attribute):
            owner = self._receiver_class(fn, expr.value)
            if owner:
                found = self.method(owner[0], expr.attr, skip_self=owner[1])
                return (found, "") if found else (None, f"unresolved:{owner[0]}.{expr.attr}")
        qual = self.qualify(fn, expr)
        if qual is None:
            return None, "dynamic"
        if qual in self.functions:
            return qual, ""
        if qual in self.classes:
            init = self.method(qual, "__init__")
            return (init, "") if init else (None, f"class:{qual}")
        if qual in self.values and depth < _ALIAS_HOPS:
            scope, value = self.values[qual]
            if isinstance(value, (ast.Name, ast.Attribute)) or (
                isinstance(value, ast.Call) and self.qualify(scope, value.func) == "functools.partial"
            ):
                return self.resolve(scope, value, depth + 1)
        if qual.startswith("builtins."):
            return None, f"builtin:{qual}"
        parts = qual.split(".")
        if not any(".".join(parts[:cut]) in self.index.modules for cut in range(1, len(parts) + 1)):
            return None, f"external:{qual}"
        return None, f"unresolved:{qual}"

    def _receiver_class(self, fn: Function, receiver: ast.AST) -> tuple[str, bool] | None:
        """(class, skip_self) for `self.`, `cls.`, `super().` and receivers whose class is known locally."""
        if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name) and receiver.func.id == "super":
            owner = self._enclosing_class(fn)
            return (owner, True) if owner else None
        if isinstance(receiver, ast.Name) and receiver.id in ("self", "cls"):
            owner = self._enclosing_class(fn)
            return (owner, False) if owner else None
        if isinstance(receiver, ast.Name):
            known = self._variable_class(fn, receiver)
            return (known, False) if known else None
        return None

    def _enclosing_class(self, fn: Function) -> str | None:
        scope: Function | None = fn
        while scope is not None and scope.cls is None:
            scope = scope.parent
        return scope.cls if scope else None

    def _variable_class(self, fn: Function, variable: ast.Name) -> str | None:
        """Project class of a variable from its parameter annotation or its single `x = Class(...)` assignment."""
        scope = self.defining_scope(fn, variable.id)
        if scope is None:
            return None
        if not isinstance(scope.node, ast.Module):
            for arg in _params(scope.node):
                if arg.arg == variable.id and arg.annotation is not None:
                    qual = self.qualify(scope, arg.annotation)
                    if qual in self.classes:
                        return qual
        assigned = self.values.get(self.qualify(fn, variable) or "")
        if assigned and isinstance(assigned[1], ast.Call):
            qual = self.qualify(assigned[0], assigned[1].func)
            if qual in self.classes:
                return qual
        return None

    def dependencies_of(self, fn: Function) -> tuple[str, ...]:
        """FastAPI `Depends(f)` / `Security(f)` targets of a handler's parameters, in parameter order."""
        if not isinstance(fn.node, _DEFS):
            return ()
        args = fn.node.args
        positional = [*args.posonlyargs, *args.args]
        defaults: dict[str, ast.expr] = dict(zip([a.arg for a in positional[len(positional) - len(args.defaults):]], args.defaults))
        defaults |= {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None}
        found = []
        for arg in [*positional, *args.kwonlyargs]:
            for scope, marker in [*self._annotated_markers(fn, arg.annotation), (fn, defaults.get(arg.arg))]:
                target = self.depends_call(scope, marker)
                if target:
                    found.append(target)
        return tuple(found)

    def depends_call(self, fn: Function, node: ast.AST | None) -> str | None:
        if not isinstance(node, ast.Call):
            return None
        name = self.qualify(fn, node.func) or ""
        if not (name.startswith("fastapi.") and name.rsplit(".", 1)[-1] in ("Depends", "Security")):
            return None
        target = _depends_target(node)
        return self.resolve(fn, target)[0] if target is not None else None

    def _annotated_markers(self, fn: Function, annotation: ast.expr | None) -> list[tuple[Function, ast.expr]]:
        """`Annotated[T, *markers]` metadata, following module-level aliases; each marker with its defining scope."""
        scope = fn
        for _ in range(_ALIAS_HOPS):
            if isinstance(annotation, ast.Subscript):
                if (self.qualify(scope, annotation.value) or "").rsplit(".", 1)[-1] == "Annotated":
                    elts = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else []
                    return [(scope, e) for e in elts[1:]]
                return []
            qual = self.qualify(scope, annotation) if annotation is not None else None
            if qual not in self.values:
                return []
            scope, annotation = self.values[qual]
        return []

    def edges(self) -> dict[str, tuple[str, ...]]:
        out: dict[str, set[str]] = {}
        for call in self.calls:
            if call.callee:
                out.setdefault(call.caller, set()).add(call.callee)
        return {caller: tuple(sorted(callees)) for caller, callees in sorted(out.items())}

    def reverse(self) -> dict[str, tuple[str, ...]]:
        out: dict[str, set[str]] = {}
        for caller, callees in self.edges().items():
            for callee in callees:
                out.setdefault(callee, set()).add(caller)
        return {callee: tuple(sorted(callers)) for callee, callers in sorted(out.items())}

    def sccs(self) -> list[tuple[str, ...]]:
        """Tarjan's strongly connected components, callees before callers (iterative)."""
        edges = self.edges()
        index: dict[str, int] = {}
        low: dict[str, int] = {}
        stack: list[str] = []
        on_stack: set[str] = set()
        out: list[tuple[str, ...]] = []
        for start in sorted(self.functions):
            if start in index:
                continue
            index[start] = low[start] = len(index)
            stack.append(start)
            on_stack.add(start)
            work = [(start, iter(edges.get(start, ())))]
            while work:
                node, successors = work[-1]
                for nxt in successors:
                    if nxt not in index:
                        index[nxt] = low[nxt] = len(index)
                        stack.append(nxt)
                        on_stack.add(nxt)
                        work.append((nxt, iter(edges.get(nxt, ()))))
                        break
                    if nxt in on_stack:
                        low[node] = min(low[node], index[nxt])
                else:
                    work.pop()
                    if work:
                        low[work[-1][0]] = min(low[work[-1][0]], low[node])
                    if low[node] == index[node]:
                        component = []
                        while True:
                            member = stack.pop()
                            on_stack.discard(member)
                            component.append(member)
                            if member == node:
                                break
                        out.append(tuple(sorted(component)))
        return out


def _collect(cg: CallGraph, module: Module) -> None:
    index = cg.index
    top = Function(module.name, module, module.tree, None, None, _locals(module.tree, index, module))
    cg.functions[top.qualname] = top
    cg.by_node[module.tree] = top
    todo: list[tuple[ast.AST, Function, str | None, str]] = [(module.tree, top, None, f"{module.name}.")]
    while todo:
        container, scope, cls, prefix = todo.pop()
        for node in own_nodes(container):
            if isinstance(node, (*_DEFS, ast.Lambda)):
                name = node.name if isinstance(node, _DEFS) else f"<lambda@{node.lineno}:{node.col_offset}>"
                qual = prefix + name
                fn = Function(qual, module, node, scope, cls, _locals(node, index, module))
                cg.functions.setdefault(qual, fn)
                cg.by_node[node] = fn
                todo.append((node, fn, None, f"{qual}.<locals>."))
            elif isinstance(node, ast.ClassDef):
                qual = prefix + node.name
                cg.class_nodes.setdefault(qual, (scope, node))
                todo.append((node, scope, qual, f"{qual}."))
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                        target, value = stmt.targets[0], stmt.value
                    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                        target, value = stmt.target, stmt.value
                    else:
                        continue
                    if isinstance(target, ast.Name):
                        cg.values.setdefault(f"{qual}.{target.id}", (scope, value))


def _single_assignments(cg: CallGraph) -> None:
    counts: Counter[str] = Counter()
    values: dict[str, tuple[Function, ast.expr]] = {}
    for fn in list(cg.functions.values()):
        if isinstance(fn.node, ast.Lambda):
            continue
        for node in own_nodes(fn.node):
            if isinstance(node, ast.Global):
                for name in node.names:
                    counts[f"{fn.module.name}.{name}"] += 2
                continue
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                targets, value = [node.target], node.value
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                targets = [node.target]
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                targets = [i.optional_vars for i in node.items if i.optional_vars is not None]
            for target in targets:
                for leaf in (n for n in ast.walk(target) if isinstance(n, ast.Name)):
                    qual = cg.qualify(fn, leaf)
                    if qual is None:
                        continue
                    counts[qual] += 1 if target is leaf and isinstance(node, (ast.Assign, ast.AnnAssign)) else 2
                    if target is leaf and value is not None:
                        values[qual] = (fn, value)
    for qual, assigned in values.items():
        if counts[qual] == 1:
            cg.values.setdefault(qual, assigned)


def build_callgraph(index: ModuleIndex) -> CallGraph:
    cg = CallGraph(index)
    for module in index.modules.values():
        _collect(cg, module)
    cg.classes = {qual: () for qual in cg.class_nodes}
    for qual, (scope, klass) in cg.class_nodes.items():
        cg.classes[qual] = tuple(q for q in (cg.qualify(scope, b) for b in klass.bases) if q)
    _single_assignments(cg)
    for fn in cg.functions.values():
        _link(cg, fn)
    return cg


def _link(cg: CallGraph, fn: Function) -> None:
    node = fn.node
    if isinstance(node, _DEFS):
        fn.decorators = tuple(
            cg.qualify(fn.parent or fn, d.func if isinstance(d, ast.Call) else d) or "?" for d in node.decorator_list
        )
        fn.dependencies = cg.dependencies_of(fn)
        for decorator in fn.decorators:
            if decorator in cg.functions:
                cg.calls.append(Call(fn.qualname, node.lineno, node.col_offset, decorator, "decorator"))
        for dependency in fn.dependencies:
            cg.calls.append(Call(fn.qualname, node.lineno, node.col_offset, dependency, "depends"))
    for call in own_nodes(node):
        if isinstance(call, ast.Call):
            callee, reason = cg.resolve(fn, call.func)
            cg.calls.append(Call(fn.qualname, call.lineno, call.col_offset, callee, reason))


def add_function(cg: CallGraph, qualname: str, parent: Function, node: ast.FunctionDef, cls: str) -> Function:
    """Register a synthetic method of project class `cls` (a framework default the project does not define)."""
    fn = Function(qualname, parent.module, node, parent, cls, _locals(node, cg.index, parent.module))
    cg.functions[qualname] = fn
    cg.by_node[node] = fn
    _link(cg, fn)
    return fn
