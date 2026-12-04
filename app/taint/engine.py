"""Pass 2: USER taint, transfer functions, summaries, SCC fixpoint, flow reconstruction (plan §6.7-6.9).

A value's taint is a map from a key (origin, raw, cleaned classes) to the shortest
witness chain of `Step`s. Origins are request sources (`src:...`) or, inside a
function summary, the function's own parameters (`p:<name>`). `raw` is the §6.7
shape flag (False = WRAPPED). `cleaned` holds the sink classes a sanitizer or a
guard made safe.

Guard sanitizers are applied on the branch edge whose polarity makes the guard
hold. A node keeps the cleaned value only if every path into it crossed such an
edge, which is the §3.4 rule "the guard dominates the sink and the sink lies in
its allow region".
"""

import ast
import hashlib
import json
import re
import string
import time
from collections import Counter
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from app.taint.callgraph import CallGraph, Function, _params, build_callgraph, own_nodes
from app.taint.cfg import ENTRY, Node, build_cfg
from app.taint.confidence import tier
from app.taint.consts import UNKNOWN, Lookup, assumption_lookup, evaluate, prune
from app.taint import incremental
from app.taint.frameworks import discover_routes
from app.taint.loader import load_project
from app.taint.model import Finding, Kind, Step, TaintReport
from app.taint.principal import Shape, shape, source_shapes

ENGINE_VERSION = "0.6.1"
MODEL_FILES = ("deny_exits.yml", "fetches.yml", "propagators.yml", "sanitizers.yml", "sinks.yml", "sources.yml")
ALL = "all"
MAX_FACTS = 20_000
_STEPS_PER_NODE = 50
_ALIAS_HOPS = 8
_CODE = 120
_PREDICATES = frozenset({"isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier"})
_NORMALIZERS = frozenset({"os.path.realpath", "os.path.abspath", "os.path.normpath"})
_PATTERN_CHARS = frozenset(string.ascii_letters + string.digits + "_-[]+*?{},")
_FIXED_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#\\\s]+[/?#]")
_SSRF = frozenset({"ssrf"})

Key = tuple[str, bool, frozenset[str]]
Chain = tuple[Step, ...]
Value = dict[Key, Chain]
State = dict[str, Value]
HitKey = tuple[int, str, int, int, str, str]  # sink rule, file, line, col, argument, origin
Hit = tuple[Key, Chain, str, str]  # key, chain ending in the sink step, base tier, sink function
Cleans = list[tuple[str, frozenset[str]]]


@dataclass(frozen=True)
class Models:
    sources: dict[str, Any]
    sinks: list[dict[str, Any]]
    sanitizers: dict[str, frozenset[str]]
    propagators: dict[str, Any]
    noreturn: frozenset[str]
    known_types: frozenset[str]
    fetches: dict[str, Any]
    digest: str
    request_shapes: frozenset[Shape] = frozenset()
    deny_responses: frozenset[str] = frozenset()
    excluded: tuple[tuple[str, frozenset[str]], ...] = ()  # deny guard `if text in x` -> classes cleaned


@cache
def load_models() -> Models:
    base = files("rules").joinpath("taint", "models")
    texts = {name: base.joinpath(name).read_text() for name in MODEL_FILES}
    data = {name: yaml.safe_load(text) for name, text in texts.items()}
    sanitizers: dict[str, frozenset[str]] = {}
    for entry in data["sanitizers.yml"]:
        if "excluded" in entry:
            continue
        sanitizers.update(dict.fromkeys(entry["calls"], frozenset([ALL] if entry["cleans"] == ALL else entry["cleans"])))
    propagators = data["propagators.yml"]
    return Models(
        data["sources.yml"], data["sinks.yml"], sanitizers, propagators,
        frozenset(data["deny_exits.yml"]["noreturn_calls"]), frozenset(propagators["returns"].values()),
        data["fetches.yml"], hashlib.sha256(json.dumps(texts, sort_keys=True).encode()).hexdigest(),
        source_shapes(data["sources.yml"]["request_shapes"]), frozenset(data["deny_exits.yml"]["deny_responses"]),
        tuple((text, frozenset(e["cleans"])) for e in data["sanitizers.yml"] if "excluded" in e for text in e["excluded"]),
    )


@dataclass(slots=True)
class Summary:
    returns: Value = field(default_factory=dict)
    hits: dict[HitKey, Hit] = field(default_factory=dict)  # parameter origins only


def _code(node: ast.AST) -> str:
    try:
        text = ast.unparse(node).splitlines()[0]
    except (ValueError, IndexError, RecursionError):
        return ""
    return text if len(text) <= _CODE else text[: _CODE - 1] + "…"


def _better(new: Chain, old: Chain | None) -> bool:
    return old is None or (len(new), new) < (len(old), old)


def _join(*values: Value) -> Value:
    out: Value = {}
    for value in values:
        for key, chain in value.items():
            if _better(chain, out.get(key)):
                out[key] = chain
    return out


def _fixed_host(prefix: object) -> bool:
    """A constant URL prefix that already fixes scheme://host[:port]/: what follows it can't change the host."""
    return isinstance(prefix, str) and _FIXED_HOST.match(prefix) is not None


def _extend(value: Value, step: Step) -> Value:
    return {key: chain + (step,) for key, chain in value.items()}


def _clean(value: Value, classes: frozenset[str]) -> Value:
    if ALL in classes:
        return {}
    return _join(*({(o, raw, cleaned | classes): chain} for (o, raw, cleaned), chain in value.items()))


def _blocked(rule: dict[str, Any], raw: bool, cleaned: frozenset[str]) -> bool:
    return ALL in cleaned or rule["class"] in cleaned or (rule.get("shape") == "RAW" and not raw)


def safe_pattern(pattern: object, *, anchored: bool) -> bool:
    """Regex that admits only `[A-Za-z0-9_-]`-style characters over the whole value (plan §9.3)."""
    if not isinstance(pattern, str):
        return False
    body = pattern
    if not anchored:
        if not (body.startswith("^") and (body.endswith("$") or body.endswith(r"\Z"))):
            return False
        body = body[1:].removesuffix("$").removesuffix(r"\Z")
    body = body.replace(r"\d", "").replace(r"\w", "").replace(r"\-", "")
    return bool(body) and set(body) <= _PATTERN_CHARS


class _Analysis:
    """One function: worklist over its pruned CFG, collecting returns and sink hits."""

    def __init__(self, engine: "Engine", fn: Function) -> None:
        self.e = engine
        self.cg = engine.cg
        self.fn = fn
        self.file = fn.module.path
        nonlocals = {n for node in ast.walk(fn.node) if isinstance(node, ast.Nonlocal) for n in node.names}
        local = frozenset() if isinstance(fn.node, ast.Module) else fn.locals - nonlocals
        if "assume" in engine.ablate:
            self.lookup: Lookup = lambda _expr: UNKNOWN
            self.cfg = build_cfg(fn.node)
        else:
            self.lookup = assumption_lookup(self.cg, fn, engine.config.assume)
            self.cfg = prune(build_cfg(fn.node), self.lookup, local)
        labels: dict[int, set[str]] = {}
        for a, _, label in self.cfg.edges:
            if self.cfg.nodes[a].kind == "branch" and label in ("T", "F"):
                labels.setdefault(a, set()).add(label)
        self.folded = {self.cfg.nodes[a].ast: "T" in found for a, found in labels.items() if len(found) == 1}
        self.state: State = {}
        self.returns: Value = {}
        self.hits: dict[HitKey, Hit] = {}
        self.limit = ""
        self.used: set[str] = set()  # callees whose summaries this analysis applied
        self.types: dict[str, str | None] = {}
        self._local_types()
        self.stores = Counter(n.id for n in ast.walk(fn.node) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load))
        self.fixed_params = set() if isinstance(fn.node, ast.Module) else {a.arg for a in _params(fn.node) if not self.stores[a.arg]}
        self.slots: dict[ast.AST, str] = {}  # append call / constant-index read of a simple local list -> element path
        self._simple_lists()

    def _simple_lists(self) -> None:
        """`xs = []` then top-level `xs.append(e)` / `xs.pop(k)` statements and `xs[k]` reads in the same block.

        Each append gets its own element path, so a read sees only the element at that position. A list
        used any other way keeps whole-object taint.
        """
        blocks = [self.fn.node, *(n for n in own_nodes(self.fn.node) if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)))]
        for body in (b for n in blocks for f in ("body", "orelse", "finalbody") if isinstance(b := getattr(n, f, None), list)):
            for start, stmt in enumerate(body):
                if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                        and isinstance(stmt.value, ast.List) and not stmt.value.elts and self.stores[stmt.targets[0].id] == 1):
                    continue
                name = stmt.targets[0].id
                items: list[str] = []
                slots: dict[ast.AST, str] = {}
                uses = [n for n in ast.walk(self.fn.node) if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)]
                seen = 0
                for later in body[start + 1:]:
                    call = later.value if isinstance(later, ast.Expr) and isinstance(later.value, ast.Call) else None
                    if call is not None and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == name:
                        args = call.args
                        if call.func.attr == "append" and len(args) == 1 and not call.keywords:
                            items.append(f"{name}.[#{len(slots)}]")
                            slots[call] = items[-1]
                        elif call.func.attr == "pop" and not call.keywords and len(args) <= 1 and items:
                            index = -1 if not args else args[0].value if isinstance(args[0], ast.Constant) else None
                            if not isinstance(index, int) or not -len(items) <= index < len(items):
                                break
                            items.pop(index)
                        else:
                            break
                        seen += 1
                        continue
                    for read in ast.walk(later):
                        if (isinstance(read, ast.Subscript) and isinstance(read.value, ast.Name) and read.value.id == name
                                and isinstance(read.ctx, ast.Load) and isinstance(read.slice, ast.Constant)
                                and isinstance(read.slice.value, int) and -len(items) <= read.slice.value < len(items)):
                            slots[read] = items[read.slice.value]
                            seen += 1
                if seen == len(uses):
                    self.slots.update(slots)

    def run(self) -> None:
        succ: dict[int, list[tuple[int, str]]] = {}
        for a, b, label in self.cfg.edges:
            succ.setdefault(a, []).append((b, label))
        states: dict[int, State] = {ENTRY: self._entry_state()}
        work = [ENTRY]
        budget = _STEPS_PER_NODE * len(self.cfg.nodes) + 100
        while work:
            budget -= 1
            if budget < 0:
                self.limit = "iteration_cap"
                return
            node = self.cfg.nodes[work.pop(0)]
            self.state = dict(states[node.id])
            if not self._transfer(node):
                continue
            if sum(len(v) for v in self.state.values()) > MAX_FACTS:
                self.limit = "facts_cap"
                return
            for target, label in succ.get(node.id, ()):
                out = self._refine(node, label, self.state)
                old = states.get(target)
                merged = out if old is None else {p: _join(old.get(p, {}), out.get(p, {})) for p in {*old, *out}}
                if merged != old:
                    states[target] = merged
                    if target not in work:
                        work.append(target)

    def _entry_state(self) -> State:
        node = self.fn.node
        if isinstance(node, ast.Module):
            return {}
        state: State = {}
        sources = self.e.handler_sources(self.fn)
        for arg in _params(node):
            where = (self.file, arg.lineno, arg.col_offset)
            value: Value = {(f"p:{arg.arg}", True, frozenset()): (Step(*where, "param", _code(arg), f"parameter {arg.arg}"),)}
            if arg.arg in sources:
                note, cleaned = sources[arg.arg]
                origin = f"src:{note}@{self.file}:{arg.lineno}:{arg.col_offset}"
                value[(origin, True, cleaned)] = (Step(*where, "source", _code(arg), f"source: {note}"),)
            state[arg.arg] = value
        return state

    # -- state ----------------------------------------------------------------
    def _path(self, expr: ast.AST) -> str | None:
        fields: list[str] = []
        while isinstance(expr, (ast.Attribute, ast.Subscript)):
            if isinstance(expr, ast.Attribute):
                fields.append(expr.attr)
            else:
                key = expr.slice
                fields.append(f"[{key.value}]" if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)) else "[*]")
            expr = expr.value
        if not isinstance(expr, ast.Name):
            return None
        fields.reverse()
        return ".".join([expr.id, *fields[: self.e.config.max_access_path]])

    def _read(self, path: str) -> Value:
        """The path, its prefixes (whole-object taint), `[*]` siblings, and everything stored below it."""
        parts = path.split(".")
        wanted = {".".join(parts[:i]) for i in range(1, len(parts) + 1)}
        wanted |= {".".join([*parts[: i - 1], "[*]"]) for i in range(2, len(parts) + 1) if parts[i - 1].startswith("[")}
        prefix = path + "."
        return _join(*(v for p, v in self.state.items() if p in wanted or p.startswith(prefix)))

    def _assign(self, target: ast.AST, value: Value, stmt: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._assign(element, value, stmt)
            return
        if isinstance(target, ast.Starred):
            self._assign(target.value, value, stmt)
            return
        path = self._path(target)
        if path is None:
            return
        if value:
            line, col = getattr(stmt, "lineno", 0), getattr(stmt, "col_offset", 0)
            value = _extend(value, Step(self.file, line, col, "step", _code(stmt), f"assign {path}"))
        if isinstance(target, ast.Name):
            self._kill(path)
            if value:
                self.state[path] = value
        elif value:
            self.state[path] = _join(self.state.get(path, {}), value)

    def _kill(self, path: str) -> None:
        prefix = path + "."
        for p in [p for p in self.state if p == path or p.startswith(prefix)]:
            del self.state[p]

    # -- transfer -------------------------------------------------------------
    def _transfer(self, node: Node) -> bool:
        """Apply `node` to self.state; False when no path continues past it (a noreturn call)."""
        a: Any = node.ast
        if node.kind == "branch":
            self.ev(a)
        elif node.kind == "loop" and isinstance(a, (ast.For, ast.AsyncFor)):
            self._assign(a.target, self.ev(a.iter), a)
        elif node.kind == "handler" and a.name:
            self._kill(a.name)
        elif node.kind == "case":
            subject = self.state.get("<match>", {})
            for leaf in ast.walk(a.pattern):
                name = getattr(leaf, "name", None) or getattr(leaf, "rest", None)
                if isinstance(name, str):
                    self._kill(name)
                    if subject:
                        self.state[name] = subject
        elif node.kind == "stmt":
            return self._statement(a)
        return True

    def _statement(self, s: ast.AST) -> bool:
        if isinstance(s, ast.Assign):
            value = self.ev(s.value)
            for target in s.targets:
                self._assign(target, value, s)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self._assign(s.target, self.ev(s.value), s)
        elif isinstance(s, ast.AugAssign):
            self._assign(s.target, _join(self.ev(s.value), self.ev(s.target)), s)
        elif isinstance(s, ast.Return) and s.value is not None:
            value = self.ev(s.value)
            if value:
                step = Step(self.file, s.lineno, s.col_offset, "step", _code(s), "return")
                self.returns = _join(self.returns, _extend(value, step))
                if not isinstance(s.value, (ast.Call, ast.Dict, ast.List, ast.Tuple)):
                    self._return_sinks(s, value)
        elif isinstance(s, ast.Expr):
            self.ev(s.value)
            if isinstance(s.value, ast.Call) and self.cg.qualify(self.fn, s.value.func) in self.e.models.noreturn:
                return False
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                value = self.ev(item.context_expr)
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, value, s)
        elif isinstance(s, ast.Match):
            self.state["<match>"] = self.ev(s.subject)
        elif isinstance(s, ast.Raise):
            self.ev(s.exc)
        elif isinstance(s, ast.Delete):
            for target in s.targets:
                path = self._path(target)
                if path:
                    self._kill(path)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._kill(s.name)
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            for alias in s.names:
                self._kill((alias.asname or alias.name).partition(".")[0])
        return True

    # -- guard sanitizers (plan §9.3) -----------------------------------------
    def _refine(self, node: Node, label: str, state: State) -> State:
        if node.kind != "branch" or label not in ("T", "F") or "guards" in self.e.ablate:
            return state
        cleans = self._guard(node.ast, label == "T")
        if not cleans:
            return state
        state = dict(state)
        for path, classes in cleans:
            # A parameter never rebound holds one value, so the guard also cleans everything derived from it.
            origins = {key[0] for key in state.get(path, {})} if path in self.fixed_params else set()
            for p, value in list(state.items()):
                hit = {key: chain for key, chain in value.items() if p == path or key[0] in origins}
                if hit:
                    state[p] = _join(_clean(hit, classes), {k: c for k, c in value.items() if k not in hit})
                    if not state[p]:
                        del state[p]
        return state

    def _guard(self, test: Any, truth: bool) -> Cleans:
        """Paths a test makes safe when it evaluates to `truth`."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._guard(test.operand, not truth)
        if isinstance(test, ast.BoolOp):
            parts = [self._guard(value, truth) for value in test.values]
            if isinstance(test.op, ast.And) == truth:
                return [c for part in parts for c in part]
            # Either disjunct holds: a path every disjunct cleans is cleaned of the classes they share.
            shared = [dict(part) for part in parts]
            return [(p, frozenset.intersection(*(d[p] for d in shared))) for p in shared[0] if all(p in d for d in shared[1:])]
        if isinstance(test, ast.Name) and truth:
            # `v = MAP.get(x)` then `if not v: deny`: x is a key, if neither x nor v can change in between.
            assigned = self.cg.values.get(self.cg.qualify(self.fn, test) or "")
            if assigned and assigned[0] is self.fn and isinstance(assigned[1], ast.Call):
                call = assigned[1]
                key = call.args[0] if call.args else None
                loops = [n for n in ast.walk(self.fn.node) if isinstance(n, (ast.For, ast.AsyncFor, ast.While))]
                params = set() if isinstance(self.fn.node, ast.Module) else {a.arg for a in _params(self.fn.node)}
                if isinstance(key, ast.Name) and self.stores[key.id] <= (key.id not in params) and not any(call in ast.walk(n) for n in loops):
                    return self._guard_call(call)
        if isinstance(test, ast.Call) and truth:
            return self._guard_call(test)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)) and truth == isinstance(op, ast.In) and self._constant_keys(right):
                return self._guarded(left)
            if isinstance(op, (ast.In, ast.NotIn)) and truth != isinstance(op, ast.In) and isinstance(text := evaluate(left, self.lookup), str):
                path = self._path(right)
                classes = frozenset().union(*(c for t, c in self.e.models.excluded if t == text))
                return [(path, classes)] if path and classes else []
            if isinstance(op, (ast.Eq, ast.NotEq, ast.Is)) and truth != isinstance(op, ast.NotEq):
                if self._constant(right):
                    return self._guarded(left)
                if self._constant(left):
                    return self._guarded(right)
        return []

    def _guard_call(self, call: ast.Call) -> Cleans:
        func = call.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call) and len(func.value.args) == 1 and self.cg.qualify(self.fn, func.value.func) == "builtins.str":
            func = ast.Attribute(func.value.args[0], func.attr)  # str(p).startswith(...) tests p
        if isinstance(func, ast.Attribute):
            path = self._path(func.value)
            if path and func.attr in _PREDICATES:
                return [(path, frozenset([ALL]))]
            if path and func.attr in ("startswith", "is_relative_to") and isinstance(func.value, ast.Name):
                assigned = self.cg.values.get(self.cg.qualify(self.fn, func.value) or "")
                if assigned and isinstance(assigned[1], ast.Call):
                    made = assigned[1].func
                    if self.cg.qualify(assigned[0], made) in _NORMALIZERS or (isinstance(made, ast.Attribute) and made.attr == "resolve"):
                        return [(path, frozenset(["path"]))]
        if (
            isinstance(func, ast.Attribute) and func.attr == "get" and call.args and not call.keywords
            and (len(call.args) == 1 or isinstance(call.args[1], ast.Constant) and not call.args[1].value)
            and len(call.args) <= 2 and self._constant_keys(func.value)
        ):
            return self._guarded(call.args[0])
        qual = self.cg.qualify(self.fn, func)
        if qual in ("re.fullmatch", "re.match", "re.search") and len(call.args) > 1:
            path = self._path(call.args[1])
            if path and safe_pattern(evaluate(call.args[0], self.lookup), anchored=qual == "re.fullmatch"):
                return [(path, frozenset([ALL]))]
        return []

    def _guarded(self, expr: ast.AST) -> Cleans:
        path = self._path(expr)
        own = [(path, frozenset([ALL]))] if path else []
        parsed: Any = expr.value if isinstance(expr, ast.Attribute) else None
        if isinstance(parsed, ast.Name):  # `u = urlparse(x)` ... `u.netloc`, if x is not rebound in between
            assigned = self.cg.values.get(self.cg.qualify(self.fn, parsed) or "")
            parsed = assigned[1] if assigned and assigned[0] is self.fn else None
            source = parsed.args[0] if isinstance(parsed, ast.Call) and parsed.args else None
            if not isinstance(source, ast.Name) or any(
                isinstance(n, ast.Name) and n.id == source.id and not isinstance(n.ctx, ast.Load) and n.lineno >= source.lineno
                for n in ast.walk(self.fn.node)
            ):
                parsed = None
        if (
            isinstance(expr, ast.Attribute) and expr.attr in ("netloc", "hostname")
            and isinstance(parsed, ast.Call) and parsed.args
            and self.cg.qualify(self.fn, parsed.func) in ("urllib.parse.urlparse", "urllib.parse.urlsplit")
        ):
            inner = self._path(parsed.args[0])
            return own + ([(inner, frozenset(["ssrf", "redirect"]))] if inner else [])
        return own

    def _constant(self, expr: ast.expr) -> bool:
        return evaluate(expr, self.lookup) is not UNKNOWN

    def _constant_keys(self, expr: ast.expr, scope: Function | None = None, hops: int = 0) -> bool:
        """Membership in `expr` is fixed: a constant collection, a dict with literal keys, or a choice of those."""
        scope = scope or self.fn
        if isinstance(expr, ast.Dict):
            return all(isinstance(k, ast.Constant) for k in expr.keys)
        if isinstance(expr, ast.IfExp):
            return self._constant_keys(expr.body, scope, hops) and self._constant_keys(expr.orelse, scope, hops)
        assigned = self.cg.values.get(self.cg.qualify(scope, expr) or "") if isinstance(expr, (ast.Name, ast.Attribute)) else None
        if assigned and hops < 8:
            return self._constant_keys(assigned[1], assigned[0], hops + 1)
        return evaluate(expr, self.lookup if scope is self.fn else lambda _e: UNKNOWN) is not UNKNOWN

    # -- local type inference (plan §6.7) -------------------------------------
    def _local_types(self) -> None:
        node = self.fn.node
        if not isinstance(node, ast.Module):
            for arg in _params(node):
                qual = self.cg.qualify(self.fn, arg.annotation) if arg.annotation is not None else None
                if qual in self.e.models.known_types:
                    self.types[arg.arg] = qual
        pairs: list[tuple[str, ast.expr]] = []
        for stmt in own_nodes(node):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                pairs.append((stmt.targets[0].id, stmt.value))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                pairs += [(i.optional_vars.id, i.context_expr) for i in stmt.items if isinstance(i.optional_vars, ast.Name)]
        for _ in range(3):
            for name, value in pairs:
                found = self.type_of(value)
                if found is not None:
                    self.types[name] = found if self.types.get(name, found) == found else None

    def type_of(self, expr: ast.AST | None, fn: Function | None = None, hops: int = 0) -> str | None:
        fn = fn or self.fn
        if isinstance(expr, ast.Name) and fn is self.fn and expr.id in self.types:
            return self.types[expr.id]
        if isinstance(expr, ast.Name) and hops < _ALIAS_HOPS:
            assigned = self.cg.values.get(self.cg.qualify(fn, expr) or "")
            return self.type_of(assigned[1], assigned[0], hops + 1) if assigned else None
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return self.type_of(expr.left, fn, hops)
        if isinstance(expr, ast.Call):
            returns = self.e.models.propagators["returns"]
            qual = self.cg.qualify(fn, expr.func)
            if qual in returns:
                return returns[qual]
            callee = self.cg.resolve(fn, expr.func)[0]
            if callee and hops < _ALIAS_HOPS and not isinstance(node := self.cg.functions[callee].node, ast.Lambda):
                # A project helper: the one type all of its returns have (`get_connection()` -> ldap3.Connection).
                found = {self.type_of(r.value, self.cg.functions[callee], hops + 1)
                         for r in own_nodes(node) if isinstance(r, ast.Return)}
                return found.pop() if len(found) == 1 else None
            if isinstance(expr.func, ast.Attribute):
                owner = self.type_of(expr.func.value, fn, hops)
                return returns.get(f"{owner}.{expr.func.attr}") if owner else None
        return None

    # -- expressions ----------------------------------------------------------
    def source(self, expr: ast.AST) -> Value:
        """A request source read by this Name / Attribute / Subscript chain (plan §9.1)."""
        node = expr
        while isinstance(node, (ast.Attribute, ast.Name, ast.Subscript)):
            if not isinstance(node, ast.Subscript):
                qual = self.cg.qualify(self.fn, node) or ""
                names = [n for n in self.e.models.sources["request_attributes"] if qual == n or qual.startswith(n + ".")]
                if not names and isinstance(node, ast.Attribute) and shape(node) in self.e.models.request_shapes:
                    names = [_code(node)]
                for name in names[:1]:
                    line, col = getattr(expr, "lineno", 0), getattr(expr, "col_offset", 0)
                    step = Step(self.file, line, col, "source", _code(expr), f"source: {name}")
                    return {(f"src:{name}@{self.file}:{line}:{col}", True, frozenset()): (step,)}
            if isinstance(node, ast.Name):
                break
            node = node.value
        return {}

    def ev(self, expr: ast.AST | None) -> Value:
        if expr is None or isinstance(expr, (ast.Constant, ast.Lambda)):
            return {}
        if isinstance(expr, (ast.Compare, ast.UnaryOp)) and not isinstance(getattr(expr, "op", None), (ast.USub, ast.UAdd, ast.Invert)):
            for child in ast.iter_child_nodes(expr):
                self.ev(child)
            return {}
        if isinstance(expr, (ast.Name, ast.Attribute, ast.Subscript)):
            if isinstance(expr, ast.Subscript):
                self.ev(expr.slice)
                if expr in self.slots:
                    return self._read(self.slots[expr])
            path = self._path(expr)
            base = self._read(path) if path is not None else self.ev(getattr(expr, "value", None))
            return _join(base, self.source(expr))
        if isinstance(expr, ast.Call):
            return self.call(expr)
        if isinstance(expr, ast.IfExp):  # the value is one arm; the test only selects it
            self.ev(expr.test)
            if expr.test in self.folded:
                return self.ev(expr.body if self.folded[expr.test] else expr.orelse)
            return _join(self.ev(expr.body), self.ev(expr.orelse))
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self._comprehension(expr)
        if isinstance(expr, ast.NamedExpr):
            value = self.ev(expr.value)
            self._assign(expr.target, value, expr)
            return value
        if isinstance(expr, (ast.Yield, ast.YieldFrom)):
            self.returns = _join(self.returns, self.ev(expr.value))
            return {}
        if isinstance(expr, ast.JoinedStr) or (isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add)):
            return self._concat(expr)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
            template = evaluate(expr.left, self.lookup)
            if isinstance(template, str) and _fixed_host(template.partition("%")[0]):
                return _clean(self.ev(expr.right), _SSRF)
        return _join(*(self.ev(child) for child in ast.iter_child_nodes(expr) if isinstance(child, ast.expr)))

    def _concat(self, expr: ast.JoinedStr | ast.BinOp) -> Value:
        """String building: a part after a constant prefix can't be absolute (`path.relative` -> `path`); a part
        between two constants ending / starting with quote q can't leave that literal (`<class>.quote<q>` -> class);
        a part after a constant prefix that fixes the URL host can't redirect the request (`ssrf`)."""
        parts: list[ast.expr] = []
        todo: list[ast.expr] = [expr]
        while todo:
            part = todo.pop()
            if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
                todo += [part.right, part.left]
            elif isinstance(part, ast.JoinedStr):
                todo += reversed(part.values)
            else:
                parts.append(part.value if isinstance(part, ast.FormattedValue) else part)
        values = [evaluate(p, self.lookup) for p in parts]
        texts = [v if isinstance(v, str) else "" for v in values]
        fixed = next((i for i, v in enumerate(values) if not isinstance(v, str)), len(parts))
        host = _fixed_host("".join(texts[:fixed]))
        out: Value = {}
        for i, part in enumerate(parts):
            before, after = texts[i - 1] if i else "", texts[i + 1] if i + 1 < len(parts) else ""
            for (origin, raw, cleaned), chain in self.ev(part).items():
                quote = before[-1:] if before[-1:] in ("'", '"') and after[:1] == before[-1:] else None
                promoted = {c.partition(".")[0] for c in cleaned if quote and c.endswith(".quote" + quote)}
                if i and texts[0] and "path.relative" in cleaned:
                    promoted.add("path")
                if host and i >= fixed:
                    promoted.add("ssrf")
                key = (origin, raw, cleaned | promoted)
                if _better(chain, out.get(key)):
                    out[key] = chain
        return out

    def _comprehension(self, expr: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp) -> Value:
        saved = self.state
        self.state = dict(saved)
        for generator in expr.generators:
            self._assign(generator.target, self.ev(generator.iter), generator.iter)
            for condition in generator.ifs:
                self.ev(condition)
        values = [expr.key, expr.value] if isinstance(expr, ast.DictComp) else [expr.elt]
        out = _join(*(self.ev(v) for v in values))
        self.state = saved
        return out

    def call(self, node: ast.Call) -> Value:
        func = node.func
        receiver = func.value if isinstance(func, ast.Attribute) else None
        method = func.attr if isinstance(func, ast.Attribute) else None
        qual = self.cg.qualify(self.fn, func)
        owner = self.type_of(receiver) if receiver is not None else None
        name = f"{owner}.{method}" if owner else (qual or "")
        source = self.source(func)
        receiver_value = self.ev(receiver) if receiver is not None and not source else {}
        args = [self.ev(a.value if isinstance(a, ast.Starred) else a) for a in node.args]
        keywords = {k.arg or "**": self.ev(k.value) for k in node.keywords}
        if source:
            return source
        self._sinks(node, name, qual, method, receiver, owner, args, keywords, receiver_value)
        target = None if "interproc" in self.e.ablate else self.cg.resolve(self.fn, func)[0]
        if target and target in self.e.summaries and not target.endswith(".__init__"):
            return self._apply(node, target, args, keywords, receiver_value)
        models = self.e.models
        props = models.propagators
        path = self._path(receiver) if receiver is not None and not target else None
        if path and (name in props["keyed_stores"] or name in props["keyed_loads"]):
            n = props["keyed_stores"].get(name) or props["keyed_loads"][name]
            keys = [f"[{a.value}]" if isinstance(a, ast.Constant) and isinstance(a.value, (str, int)) else "[*]" for a in node.args[:n]]
            path = ".".join([path, *keys][: self.e.config.max_access_path + 1])
            if name in props["keyed_loads"]:
                return self._read(path)
            if len(args) > n:
                self.state[path] = _join(self.state.get(path, {}), _extend(args[n], self._step(node, f"store {path}")))
            return {}
        path = self.slots.get(node, path)
        if path and method in props["store_methods"] and (stored := _join(*args, *keywords.values())):
            self.state[path] = _join(self.state.get(path, {}), _extend(stored, self._step(node, f"store {path}")))
        lookup = method in props["lookup_methods"] and not target
        everything = _join(receiver_value, *args[1 if lookup else 0:], *keywords.values())
        if not everything or lookup:
            return everything
        if name in models.sanitizers:
            return _clean(everything, models.sanitizers[name])
        if method == "format" and not target and receiver is not None:
            template = evaluate(receiver, self.lookup)
            if isinstance(template, str) and _fixed_host(template.partition("{")[0]):
                return _clean(everything, _SSRF)
        if method == "replace" and not target and len(node.args) == 2:
            # x.replace("'", "&apos;"): one pass removes every one-character token the replacement lacks.
            old, new = (evaluate(a, self.lookup) for a in node.args)
            if isinstance(old, str) and isinstance(new, str) and len(old) == 1 and old not in new:
                classes = frozenset().union(*(c for t, c in models.excluded if t == old))
                if classes:
                    return _clean(everything, classes)
        if name in props["wrap_calls"] or method in props["wrap_methods"]:
            return {(o, False, c): chain for (o, _, c), chain in everything.items()}
        if name in props["keep_calls"] or (method in props["keep_methods"] and not target):
            return everything
        label = name or method or "call"
        step = Step(self.file, node.lineno, node.col_offset, "step", _code(node), f"assumed: {label} propagates its arguments", True)
        return _extend(everything, step)

    def _step(self, node: ast.AST, note: str) -> Step:
        return Step(self.file, getattr(node, "lineno", 0), getattr(node, "col_offset", 0), "step", _code(node), note)

    def _sinks(self, node: ast.Call, name: str, qual: str | None, method: str | None, receiver: ast.expr | None,
               owner: str | None, args: list[Value], keywords: dict[str, Value], receiver_value: Value) -> None:
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
        for index, rule in enumerate(self.e.models.sinks):
            base = None
            if name in rule.get("calls", ()) or qual in rule.get("calls", ()):
                base = "HIGH"
            elif method in rule.get("method", ()):
                if owner:
                    base = "HIGH" if owner in rule.get("receiver_types", ()) else None
                elif isinstance(receiver, ast.Attribute) and receiver.attr == rule.get("receiver_attr"):
                    base = "HIGH"
                else:
                    base = rule.get("receiver_unknown")
            if base is None or self._safe_keywords(node, rule) or ("unsafe_parser" in rule and not self._unsafe_parser(node, rule["unsafe_parser"])):
                continue
            for spec in rule["args"]:
                expr: ast.expr | None
                if spec == "receiver":
                    value, expr = receiver_value, receiver
                elif isinstance(spec, int):
                    if spec >= len(node.args) or any(isinstance(a, ast.Starred) for a in node.args[: spec + 1]):
                        continue
                    value, expr = args[spec], node.args[spec]
                elif spec in keywords:
                    value, expr = keywords[spec], next(k.value for k in node.keywords if k.arg == spec)
                else:
                    continue
                if rule.get("list_program") and not shell and isinstance(expr, (ast.List, ast.Tuple)):
                    value = self.ev(expr.elts[0]) if expr.elts else {}
                note = f"sink {rule['id']}: {name or qual or method} argument {spec}"
                step = Step(self.file, node.lineno, node.col_offset, "sink", _code(node), note)
                for (origin, raw, cleaned), chain in value.items():
                    if not _blocked(rule, raw, cleaned):
                        hit_key = (index, self.file, node.lineno, node.col_offset, str(spec), origin)
                        self._record(hit_key, ((origin, raw, cleaned), chain + (step,), base, self.fn.qualname))

    def _return_sinks(self, s: ast.Return, value: Value) -> None:
        """A route handler's returned text is the response body (Flask: text/html)."""
        framework = self.e.handlers.get(self.fn.qualname)
        for index, rule in enumerate(self.e.models.sinks):
            if framework in rule.get("handler_return", ()):
                step = Step(self.file, s.lineno, s.col_offset, "sink", _code(s), f"sink {rule['id']}: {framework} handler return")
                for (origin, raw, cleaned), chain in value.items():
                    if not _blocked(rule, raw, cleaned):
                        self._record((index, self.file, s.lineno, s.col_offset, "return", origin),
                                     ((origin, raw, cleaned), chain + (step,), "HIGH", self.fn.qualname))

    def _unsafe_parser(self, node: ast.Call, spec: dict[str, Any]) -> bool:
        """The call's parser argument is built by one of `spec`'s calls with all of its keyword constants."""
        position, keyword = spec["args"]
        expr: ast.AST | None = node.args[position] if position < len(node.args) else next((k.value for k in node.keywords if k.arg == keyword), None)
        scope = self.fn
        for _ in range(_ALIAS_HOPS):
            if not isinstance(expr, (ast.Name, ast.Attribute)) or (assigned := self.cg.values.get(self.cg.qualify(scope, expr) or "")) is None:
                break
            scope, expr = assigned
        return (
            isinstance(expr, ast.Call) and self.cg.qualify(scope, expr.func) in spec["calls"]
            and all(any(k.arg == key and isinstance(k.value, ast.Constant) and k.value.value == want for k in expr.keywords)
                    for key, want in spec["keywords"].items())
        )

    def _safe_keywords(self, node: ast.Call, rule: dict[str, Any]) -> bool:
        return any(
            k.arg == keyword and self.cg.qualify(self.fn, k.value) in safe
            for keyword, safe in rule.get("safe_keywords", {}).items() for k in node.keywords
        )

    def _record(self, key: HitKey, hit: Hit) -> None:
        old = self.hits.get(key)
        if old is None or _better(hit[1], old[1]):
            self.hits[key] = hit

    def _apply(self, node: ast.Call, target: str, args: list[Value], keywords: dict[str, Value], receiver_value: Value) -> Value:
        """Substitute this call's arguments into the callee summary (plan §6.8)."""
        callee = self.cg.functions[target]
        summary = self.e.summaries[target]
        self.used.add(target)
        bound: dict[str, Value] = {}
        if not isinstance(callee.node, ast.Module):
            spec = callee.node.args
            params = [a.arg for a in [*spec.posonlyargs, *spec.args]]
            if callee.cls and params and params[0] in ("self", "cls") and isinstance(node.func, ast.Attribute):
                bound[params.pop(0)] = receiver_value
            names = {a.arg for a in _params(callee.node)}
            for i, a in enumerate(node.args):
                name = params[i] if i < len(params) else (spec.vararg.arg if spec.vararg else None)
                if name and not isinstance(a, ast.Starred):
                    bound[name] = _join(bound.get(name, {}), args[i])
            for key, value in keywords.items():
                name = key if key in names else (spec.kwarg.arg if spec.kwarg else None)
                if key != "**" and name:
                    bound[name] = _join(bound.get(name, {}), value)
            spread = _join(*(args[i] for i, a in enumerate(node.args) if isinstance(a, ast.Starred)), keywords.get("**", {}))
            if spread:
                for name in names:
                    bound[name] = _join(bound.get(name, {}), spread)
        step = Step(self.file, node.lineno, node.col_offset, "call", _code(node), f"call {target}")
        out: Value = {}
        for (origin, raw, cleaned), chain in summary.returns.items():
            for (o, r, c), prefix in self._substitute(origin, bound, step):
                new = (o, r and raw, c | cleaned)
                full = prefix + chain if prefix else chain + (step,)
                if _better(full, out.get(new)):
                    out[new] = full
        for (index, file, line, col, arg, origin), ((_, raw, cleaned), chain, base, fn) in summary.hits.items():
            for (o, r, c), prefix in self._substitute(origin, bound, step):
                if not _blocked(self.e.models.sinks[index], r and raw, c | cleaned):
                    self._record((index, file, line, col, arg, o), ((o, r and raw, c | cleaned), prefix + chain, base, fn))
        return out

    @staticmethod
    def _substitute(origin: str, bound: dict[str, Value], step: Step) -> list[tuple[Key, Chain]]:
        if not origin.startswith("p:"):
            return [((origin, True, frozenset()), ())]
        return [(key, chain + (step,)) for key, chain in bound.get(origin[2:], {}).items()]


class Engine:
    def __init__(self, root: Path, config: Any, policy: Any = None, *, changed: frozenset[str] | None = None,
                 cache_dir: Path | None = None, ablate: frozenset[str] = frozenset()) -> None:
        self.config = config
        self.ablate = ablate
        self.policy = policy
        self.models = load_models()
        self.index = load_project(root, exclude_paths=tuple(config.exclude_paths), max_file_bytes=config.max_file_bytes)
        self.cg: CallGraph = build_callgraph(self.index)
        self.routes = discover_routes(self.cg)
        self.handlers: dict[str, str] = {}
        self.url_params: dict[str, set[str]] = {}  # django handler -> URL kwargs no converter coerces
        for route in self.routes:
            self.handlers.setdefault(route.handler, route.framework)
            if route.framework == "django":
                self.url_params.setdefault(route.handler, set()).update(set(re.findall(r"\{(\w+)\}", route.path)) - set(route.safe))
        self.summaries: dict[str, Summary] = {}
        self.limits: dict[str, str] = {}
        self.hits: dict[str, dict[HitKey, Hit]] = {}
        self.changed = changed
        self.cache_path = None
        if cache_dir is not None:
            setup = [ENGINE_VERSION, self.models.digest, sorted(map(str, config.assume.items())),
                     config.max_access_path, config.max_summary_iterations, sorted(ablate)]
            self.cache_path = Path(cache_dir) / f"summaries-{incremental.digest(setup)[:24]}.json"
        self.digests: dict[str, str] = {}
        self.deps: dict[str, set[str]] = {}

    # -- handler parameter sources (plan §9.1) --------------------------------
    def handler_sources(self, fn: Function) -> dict[str, tuple[str, frozenset[str]]]:
        """Handler parameters that carry request data: name -> (source note, cleaned classes)."""
        framework = self.handlers.get(fn.qualname)
        node = fn.node
        if framework not in self.models.sources["handler_frameworks"] or not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return {}
        if framework == "flask":
            safe = set(self.models.sources["safe_converters"])
            converters = {
                name: converter
                for d in node.decorator_list for c in ast.walk(d) if isinstance(c, ast.Constant) and isinstance(c.value, str)
                for converter, name in re.findall(r"<(\w+):(\w+)>", c.value)
            }
            return {a.arg: ("flask route parameter", frozenset()) for a in _params(node) if converters.get(a.arg) not in safe}
        if framework == "connexion":
            return {a.arg: ("connexion operation parameter", frozenset()) for a in _params(node)}
        if framework == "django":
            return {a.arg: ("django URL parameter", frozenset()) for a in _params(node) if a.arg in self.url_params.get(fn.qualname, ())}
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        defaults = dict(zip([a.arg for a in positional[len(positional) - len(args.defaults):]], args.defaults))
        defaults |= {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None}
        out: dict[str, tuple[str, frozenset[str]]] = {}
        for arg in [*positional, *args.kwonlyargs]:
            kind, cleaned = self._annotation(fn, arg.annotation)
            default_kind, default_cleaned = self._marker(fn, defaults.get(arg.arg))
            if "depends" not in (kind, default_kind) and kind not in ("safe", "framework"):
                out[arg.arg] = (f"fastapi {'request object' if kind == 'request' else 'parameter'}", cleaned | default_cleaned)
        return out

    def _annotation(self, fn: Function, annotation: ast.expr | None, hops: int = 0) -> tuple[str, frozenset[str]]:
        """Classify a FastAPI parameter annotation: safe / request / framework / depends / user, plus cleaned classes."""
        sources = self.models.sources
        if annotation is None or hops > _ALIAS_HOPS:
            return "user", frozenset()
        if isinstance(annotation, ast.Constant) and annotation.value is None:
            return "safe", frozenset()
        if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
            return self._union(fn, [annotation.left, annotation.right], hops)
        if isinstance(annotation, ast.Subscript):
            base = self.cg.qualify(fn, annotation.value) or ""
            elts = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
            short = base.rsplit(".", 1)[-1]
            if short == "Annotated":
                kind, cleaned = self._annotation(fn, elts[0], hops + 1)
                for marker in elts[1:]:
                    marker_kind, marker_cleaned = self._marker(fn, marker)
                    if marker_kind == "depends":
                        return "depends", frozenset()
                    cleaned |= marker_cleaned
                return kind, cleaned
            if short in ("Optional", "Union"):
                return self._union(fn, elts, hops)
            return ("safe" if base in sources["safe_types"] else "user"), frozenset()
        qual = self.cg.qualify(fn, annotation) or ""
        if qual in sources["safe_types"] or self._is_enum(qual):
            return "safe", frozenset()
        if qual in sources["request_types"]:
            return "request", frozenset()
        if qual in sources["framework_types"]:
            return "framework", frozenset()
        if qual in self.cg.values:
            scope, value = self.cg.values[qual]
            return self._annotation(scope, value, hops + 1)
        return "user", frozenset()

    def _union(self, fn: Function, arms: list[ast.expr], hops: int) -> tuple[str, frozenset[str]]:
        kinds = [self._annotation(fn, arm, hops + 1) for arm in arms]
        unsafe = [cleaned for kind, cleaned in kinds if kind != "safe"]
        return ("user", frozenset.intersection(*unsafe)) if unsafe else ("safe", frozenset())

    def _marker(self, fn: Function, marker: ast.expr | None) -> tuple[str, frozenset[str]]:
        if not isinstance(marker, ast.Call):
            return "", frozenset()
        qual = self.cg.qualify(fn, marker.func) or ""
        if qual.startswith("fastapi.") and qual.rsplit(".", 1)[-1] in ("Depends", "Security"):
            return "depends", frozenset()
        if qual in self.models.sources["pattern_markers"]:
            for k in marker.keywords:
                if k.arg in ("pattern", "regex") and safe_pattern(evaluate(k.value, lambda e: UNKNOWN), anchored=False):
                    return "", frozenset(self.models.sources["pattern_cleans"])
        return "", frozenset()

    def _is_enum(self, qual: str) -> bool:
        return qual in self.cg.classes and any(
            base.startswith("enum.") for cls in self.cg.mro(qual) for base in self.cg.classes.get(cls, ())
        )

    # -- driver ---------------------------------------------------------------
    def run(self) -> TaintReport:
        deadline = time.monotonic() + self.config.timeout_seconds
        edges = self.cg.edges()
        cached = incremental.load(self.cache_path) if self.cache_path else {}
        skeleton = incremental.skeleton_digest(self.index) if self.cache_path else ""
        entries: dict[str, dict[str, Any]] = {}
        for component in self.cg.sccs():
            if time.monotonic() > deadline:
                raise TimeoutError(f"taint analysis exceeded {self.config.timeout_seconds}s")
            base = {n: incremental.digest([skeleton, self.cg.functions[n].module.sha256, self.handlers.get(n)]) for n in component}
            if self.cache_path and all(self._reusable(cached.get(n), base[n], component) for n in component):
                for name in component:
                    self._restore(name, cached[name])
            else:
                self._analyze(component, edges, deadline)
            if self.cache_path:
                for name in component:
                    summary = self.summaries[name]
                    returns, hits = incremental.encode_value(summary.returns), incremental.encode_hits(self.hits[name])
                    self.digests[name] = incremental.digest([returns, incremental.encode_hits(summary.hits)])
                    deps = {d: self.digests[d] for d in sorted(self.deps[name]) if d not in component}
                    entries[name] = {"base": base[name], "deps": deps, "returns": returns, "hits": hits,
                                     "limit": self.limits.get(name, "")}
        if self.cache_path:
            incremental.save(self.cache_path, entries)
        return self._report()

    def _reusable(self, entry: dict[str, Any] | None, base: str, component: tuple[str, ...]) -> bool:
        return (
            entry is not None and entry.get("base") == base and isinstance(entry.get("deps"), dict)
            and all(d in component or self.digests.get(d) == h for d, h in entry["deps"].items())
        )

    def _restore(self, name: str, entry: dict[str, Any]) -> None:
        hits = incremental.decode_hits(entry["hits"])
        self.hits[name] = hits
        self.summaries[name] = Summary(incremental.decode_value(entry["returns"]), {k: h for k, h in hits.items() if k[5].startswith("p:")})
        self.deps[name] = set(entry["deps"])
        if entry["limit"]:
            self.limits[name] = entry["limit"]

    def _analyze(self, component: tuple[str, ...], edges: dict[str, tuple[str, ...]], deadline: float) -> None:
        recursive = len(component) > 1 or component[0] in edges.get(component[0], ())
        for name in component:
            self.summaries[name] = Summary()
        for _ in range(self.config.max_summary_iterations if recursive else 1):
            if time.monotonic() > deadline:
                raise TimeoutError(f"taint analysis exceeded {self.config.timeout_seconds}s")
            changed = False
            for name in component:
                try:
                    analysis = _Analysis(self, self.cg.functions[name])
                except RecursionError:  # a statement chain too deep for the CFG: no summary, findings through it LOW
                    self.limits[name], self.hits[name], self.deps[name] = "recursion_limit", {}, set()
                    continue
                try:
                    analysis.run()
                except RecursionError:
                    analysis.limit = "recursion_limit"
                if analysis.limit:
                    self.limits[name] = analysis.limit
                summary = Summary(analysis.returns, {k: h for k, h in analysis.hits.items() if k[5].startswith("p:")})
                changed |= summary != self.summaries[name]
                self.summaries[name] = summary
                self.hits[name] = analysis.hits
                self.deps[name] = analysis.used
            if not changed:
                break
        else:
            if recursive:
                self.limits.update(dict.fromkeys(component, "iteration_cap"))

    def _report(self) -> TaintReport:
        from app.taint.authz import Authz

        findings: dict[str, Finding] = {f.fingerprint: f for f in Authz(self, self.policy).analyze()}
        for name in sorted(self.hits):
            for (index, *_), ((origin, _, _), chain, base, sink_fn) in sorted(self.hits[name].items()):
                if origin.startswith("p:"):
                    continue
                finding = self._finding(name, self.models.sinks[index], chain, base, sink_fn)
                old = findings.get(finding.fingerprint)
                if old is None or _better(finding.flow, old.flow):
                    findings[finding.fingerprint] = finding
        return TaintReport(
            engine_version=ENGINE_VERSION,
            models_hash=self.models.digest,
            assumptions=dict(sorted(self.config.assume.items())),
            findings=tuple(sorted(findings.values(), key=lambda f: (f.path, f.line, f.rule_id, f.fingerprint))),
            parse_errors=self.index.parse_errors,
            skipped_large=self.index.skipped_large,
            limits=tuple(sorted(self.limits.items())),
            stats={
                "modules": len(self.index.modules),
                "functions": len(self.cg.functions),
                "routes": len(self.routes),
                "unresolved_calls": sum(1 for c in self.cg.calls if c.callee is None),
                **({"changed_limits": sum(1 for n in self.limits if self.cg.functions[n].module.path in self.changed)}
                   if self.changed is not None else {}),
            },
            policy_hash=self.policy.digest if self.policy else "",
        )

    def _finding(self, root: str, rule: dict[str, Any], chain: Chain, base: str, sink_fn: str) -> Finding:
        sink = chain[-1]
        rule_id = f"injection.{rule['id']}"
        identity = [rule_id, sink_fn, sink.note, sink.code, chain[0].note]
        return Finding(
            rule_id=rule_id,
            kind=Kind.USER,
            cwe=rule["cwe"],
            severity=rule["severity"],
            confidence=tier(chain, base, limited=root in self.limits or sink_fn in self.limits),
            endpoint=", ".join(sorted(f"{r.method} {r.path}" for r in self.routes if r.handler == root)),
            function=sink_fn,
            path=sink.file,
            line=sink.line,
            flow=chain,
            fix_hint=rule.get("fix", ""),
            fingerprint=hashlib.sha256(json.dumps(identity).encode()).hexdigest(),
        )
