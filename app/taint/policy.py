"""Intent policy `aegis-authz.yml`: schema v1, load / validate, endpoint matching, check vs case lists (plan §8)."""

import ast
import fnmatch
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

OPS = frozenset({"read", "list", "write", "delete", "function", "none"})
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "*"})
BUILTIN_ALLOW = frozenset({"owner", "admin", "public", "authenticated", "any"})
_PARAM = re.compile(r"<(?:[^:<>]+:)?(\w+)>")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ObjectSpec:
    owner_fields: tuple[str, ...] = ()
    public_flag: str | None = None
    sensitive_fields: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Operation:
    endpoint: str
    op: str = "none"
    object: str | None = None
    allow: tuple[str, ...] = ()
    otherwise_fields: tuple[str, ...] = ()
    case: str | None = None
    internal: bool = False
    enforced_externally: bool = False

    @property
    def method(self) -> str:
        return self.endpoint.split(" ", 1)[0]

    @property
    def path(self) -> str:
        return self.endpoint.split(" ", 1)[1]


@dataclass(frozen=True, slots=True)
class AuthzPolicy:
    target: str
    approved_by: str | None
    principal_sources: tuple[str, ...]
    role_literals: tuple[tuple[str, object], ...]  # (role, literal): principal == literal
    role_fields: tuple[tuple[str, str], ...]  # (role, field): truthy principal.field
    authn_literals: tuple[object, ...]  # principal != literal means authenticated
    objects: Mapping[str, ObjectSpec] = field(default_factory=dict)
    operations: tuple[Operation, ...] = ()
    digest: str = ""
    fixtures: Mapping[str, Any] = field(default_factory=dict)  # dynamic proof: actors and owned objects (plan §11.4)
    entry_decorators: tuple[tuple[str, str, tuple[tuple[str, object], ...]], ...] = ()  # (name, gives, kwarg when)

    def match(self, method: str, path: str) -> Operation | None:
        """The operation for a route: an exact endpoint first, then the first wildcard pattern."""
        path = normalize_path(path)
        for op in self.operations:
            if op.method == method and op.path == path:
                return op
        for op in self.operations:
            if op.method in (method, "*") and fnmatch.fnmatchcase(path, op.path):
                return op
        return None


def normalize_path(path: str) -> str:
    """Flask `<int:id>` → `{id}`, so every framework's route reads like the policy."""
    return _PARAM.sub(r"{\1}", path)


def _strings(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of strings")
    return tuple(value)


def _mapping(value: Any, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a mapping")
    return value


def parse_policy(text: str) -> AuthzPolicy:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    if data.get("schema_version") != 1:
        raise PolicyError("schema_version must be 1")
    principal = _mapping(data.get("principal"), "principal")
    role_literals, role_fields = [], []
    for role, spec in _mapping(principal.get("roles"), "principal.roles").items():
        if not isinstance(spec, dict) or not {"equals_literal", "field"} & set(spec):
            raise PolicyError(f"role {role!r} needs equals_literal or field")
        if "equals_literal" in spec:
            role_literals.append((str(role), spec["equals_literal"]))
        if "field" in spec:
            role_fields.append((str(role), str(spec["field"])))
    authn = []
    for check in principal.get("authn_only_checks") or []:
        if not isinstance(check, dict) or "not_equals_literal" not in check:
            raise PolicyError("authn_only_checks entries need not_equals_literal")
        authn.append(check["not_equals_literal"])
    sources = []
    for source in principal.get("sources") or []:
        if not isinstance(source, dict) or not isinstance(source.get("expr"), str):
            raise PolicyError("principal.sources entries need expr")
        sources.append(source["expr"])
    roles = {role for role, _ in [*role_literals, *role_fields]} | {"admin"}
    decorators = []
    for entry in principal.get("entry_decorators") or []:
        gives = entry.get("gives") if isinstance(entry, dict) else None
        if not isinstance(entry.get("name") if isinstance(entry, dict) else None, str) or not (
                gives == "authn" or (isinstance(gives, str) and gives.startswith("role:") and gives[5:] in roles)):
            raise PolicyError("entry_decorators entries need name and gives: authn or role:<declared role>")
        decorators.append((entry["name"], gives, tuple(_mapping(entry.get("when"), "entry_decorators.when").items())))
    objects: dict[str, ObjectSpec] = {}
    for name, spec in _mapping(data.get("objects"), "objects").items():
        spec = _mapping(spec, f"object {name!r}")
        flag = spec.get("public_flag")
        objects[str(name)] = ObjectSpec(
            _strings(spec.get("owner_fields"), f"{name}.owner_fields"), str(flag) if flag else None,
            _strings(spec.get("sensitive_fields"), f"{name}.sensitive_fields"),
        )
    vocabulary = BUILTIN_ALLOW | {role for role, _ in [*role_literals, *role_fields]}
    operations = data.get("operations")
    if not isinstance(operations, list):
        raise PolicyError("operations must be a list")
    parsed = []
    for entry in operations:
        if not isinstance(entry, dict) or not isinstance(entry.get("endpoint"), str):
            raise PolicyError("each operation needs an endpoint")
        endpoint = entry["endpoint"]
        method, _, path = endpoint.partition(" ")
        if method not in METHODS or not path.startswith("/"):
            raise PolicyError(f"endpoint {endpoint!r} must be 'METHOD /path'")
        if entry.get("internal"):
            parsed.append(Operation(endpoint, internal=True))
            continue
        op = entry.get("op")
        if op not in OPS:
            raise PolicyError(f"{endpoint}: op must be one of {sorted(OPS)}")
        allow = _strings(entry.get("allow"), f"{endpoint}.allow")
        if set(allow) - vocabulary:
            raise PolicyError(f"{endpoint}: unknown allow value(s) {sorted(set(allow) - vocabulary)}")
        if "public" in allow and op not in ("read", "list"):
            raise PolicyError(f"{endpoint}: public is allowed for reads only")
        obj = entry.get("object")
        if obj is not None and obj not in objects:
            raise PolicyError(f"{endpoint}: object {obj!r} is not declared under objects")
        parsed.append(Operation(
            endpoint, op, obj, allow, _strings(entry.get("otherwise_fields"), f"{endpoint}.otherwise_fields"),
            entry.get("case"), False, bool(entry.get("enforced_externally")),
        ))
    approved = data.get("approved_by")
    return AuthzPolicy(
        str(data.get("target", "")), str(approved) if approved else None, tuple(sources), tuple(role_literals),
        tuple(role_fields), tuple(authn), objects, tuple(parsed), hashlib.sha256(text.encode()).hexdigest(),
        _mapping(data.get("fixtures"), "fixtures"), tuple(decorators),
    )


def load_policy(path: Path) -> AuthzPolicy:
    return parse_policy(Path(path).read_text())


def _allowed(policy: AuthzPolicy, op: Operation, actor: str, resource: Mapping[str, Any] | None) -> bool:
    roles = {role for role, literal in policy.role_literals if actor == literal}
    authenticated = all(actor != literal for literal in policy.authn_literals)
    spec = policy.objects.get(op.object or "", ObjectSpec())
    for allowed in op.allow:
        if allowed == "any" or allowed in roles or (allowed == "authenticated" and authenticated):
            return True
        if resource is not None and allowed == "owner" and any(resource.get(f) == actor for f in spec.owner_fields):
            return True
        if resource is not None and allowed == "public" and spec.public_flag and resource.get(spec.public_flag):
            return True
    return False


def check_cases(policy: AuthzPolicy, cases: Sequence[Mapping[str, Any]], *, seed: str) -> list[str]:
    """Mismatches between the policy's decision and each case's `expected_allowed` (plan §8.2).

    `seed` names the fixture ownership the cases refer to; only the BAC lab's (`lab`) exists.
    """
    if seed != "lab":
        raise PolicyError(f"unknown seed {seed!r}")
    from app.bac_lab import _seed

    documents = _seed()["documents"]
    by_case = {op.case: op for op in policy.operations if op.case}
    mismatches = []
    for case in cases:
        op = by_case.get(case["operation"])
        if op is None:
            mismatches.append(f"{case['id']}: no policy operation has case {case['operation']!r}")
            continue
        resource = documents.get(case["resource"]) if op.object else None
        decided = _allowed(policy, op, case["actor"], resource)
        if decided != case["expected_allowed"]:
            mismatches.append(f"{case['id']}: expected allowed={case['expected_allowed']}, policy says {decided}")
    return mismatches


_RELATIONS = frozenset({"ForeignKey", "OneToOneField", "relationship", "Field", "mapped_column", "Column"})


def _user_ref(value: str) -> bool:
    value = value.lower()
    return value.split(".")[0] in ("user", "users") or value.rsplit(".", 1)[-1] in ("user", "auth_user_model", "get_user_model")


def infer_policy(root: Path) -> str:
    """Draft `aegis-authz.yml` from routes and ORM models (plan §8.2); `approved_by: null` until a human reviews it.

    A model with a ForeignKey / relationship to the user model is an object whose owner fields are
    those columns. An endpoint whose handler (or view queryset) names exactly one such model is
    `allow: [owner]` on it; every other endpoint is drafted as `op: none` for review.
    """
    from app.taint.callgraph import build_callgraph
    from app.taint.frameworks import discover_routes
    from app.taint.loader import load_project

    cg = build_callgraph(load_project(root))
    routes = discover_routes(cg)
    objects: dict[str, tuple[str, list[str], str | None]] = {}  # class qualname -> (name, owner fields, public flag)
    for qual, (scope, klass) in sorted(cg.class_nodes.items()):
        owners, public = [], None
        for stmt in klass.body:
            target = stmt.targets[0] if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else getattr(stmt, "target", None)
            value = getattr(stmt, "value", None)
            if not isinstance(target, ast.Name) or value is None:
                continue
            if target.id in ("public", "is_public"):
                public = target.id
            for call in (n for n in ast.walk(value) if isinstance(n, ast.Call)):
                if (cg.qualify(scope, call.func) or "").rsplit(".", 1)[-1] not in _RELATIONS:
                    continue
                refs = [*call.args[:1], *(k.value for k in call.keywords if k.arg in ("to", "foreign_key"))]
                names = [r.value if isinstance(r, ast.Constant) else cg.qualify(scope, r.func if isinstance(r, ast.Call) else r) for r in refs]
                if any(isinstance(n, str) and _user_ref(n) for n in names) and target.id not in owners:
                    owners.append(target.id)
        if owners:
            objects[qual] = (qual.rsplit(".", 1)[-1].lower(), owners, public)
    operations: dict[str, dict[str, Any]] = {}
    for route in routes:
        endpoint = f"{route.method} {normalize_path(route.path)}"
        fn = cg.functions.get(route.handler)
        if endpoint in operations or fn is None:
            continue
        exprs: list[tuple[Any, ast.AST]] = [(fn, fn.node)]
        for cls in cg.mro(fn.cls) if fn.cls else ():
            exprs += [cg.values[f"{cls}.{a}"] for a in ("queryset", "model") if f"{cls}.{a}" in cg.values]
        named = {q for scope, node in exprs for n in ast.walk(node) if isinstance(n, (ast.Name, ast.Attribute))
                 for q in [cg.qualify(scope, n)] if q in objects}
        op = {"GET": "read", "HEAD": "read", "DELETE": "delete"}.get(route.method, "write")
        if op == "read" and "{" not in route.path:
            op = "list"
        if len(named) == 1:
            operations[endpoint] = {"endpoint": endpoint, "object": objects[named.pop()][0], "op": op, "allow": ["owner"]}
        else:
            operations[endpoint] = {"endpoint": endpoint, "op": "none"}
    data = {
        "schema_version": 1, "target": Path(root).resolve().name, "approved_by": None, "approved_at": None,
        "principal": {"sources": []},
        "objects": {
            name: {"owner_fields": owners, **({"public_flag": public} if public else {}), "sensitive_fields": []}
            for name, owners, public in sorted(objects.values())
        },
        "operations": [operations[k] for k in sorted(operations, key=lambda e: (e.split(" ", 1)[1], e))],
    }
    header = "# Draft from `aegis taint policy infer` (plan §8.2). Review every entry; `op: none` endpoints need a decision.\n"
    return header + yaml.safe_dump(data, sort_keys=False)
