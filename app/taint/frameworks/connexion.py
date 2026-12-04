"""connexion adapter: routes, sources, deny exits."""

import ast
import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]

from app.taint.callgraph import CallGraph, own_nodes
from app.taint.frameworks import keyword, literal
from app.taint.model import Route

VERBS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_APP_CLASSES = frozenset({"App", "FlaskApp", "AsyncApp"})
MAX_SPEC_BYTES = 1_000_000


def _spec(root: Path, path: Path) -> tuple[dict, str] | None:
    """The parsed spec and its text, or None if it is missing, outside the project, too large or invalid."""
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_file() or resolved.stat().st_size > MAX_SPEC_BYTES:
        return None
    text = resolved.read_text(errors="replace")
    try:
        spec = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return (spec, text) if isinstance(spec, dict) and isinstance(spec.get("paths"), dict) else None


def _base_path(spec: dict) -> str:
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        return urlsplit(str(servers[0].get("url", ""))).path.rstrip("/")
    return str(spec.get("basePath", "")).rstrip("/")


def _line(text: str, operation_id: str) -> int:
    match = re.search(rf"^\s*operationId:\s*['\"]?{re.escape(operation_id)}['\"]?\s*$", text, re.MULTILINE)
    return text.count("\n", 0, match.start()) + 1 if match else 0


def routes(cg: CallGraph) -> list[Route]:
    root = cg.index.root
    apps: dict[str, PurePosixPath] = {}
    out: list[Route] = []
    for fn in list(cg.functions.values()):
        for node in own_nodes(fn.node):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.value, ast.Call):
                constructor = cg.qualify(fn, node.value.func) or ""
                target = cg.qualify(fn, node.targets[0])
                if target and constructor.startswith("connexion.") and constructor.rsplit(".", 1)[-1] in _APP_CLASSES:
                    spec_dir = literal(cg, fn, keyword(node.value, "specification_dir"))
                    apps[target] = PurePosixPath(fn.module.path).parent / (spec_dir if isinstance(spec_dir, str) else "")
            elif (
                isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_api"
                and cg.qualify(fn, node.func.value) in apps and node.args
            ):
                name = literal(cg, fn, node.args[0])
                location = apps[cg.qualify(fn, node.func.value) or ""] / name if isinstance(name, str) else None
                loaded = _spec(root, root / location) if location else None
                if loaded is None:
                    continue
                spec, text = loaded
                base = literal(cg, fn, keyword(node, "base_path"))
                prefix = base.rstrip("/") if isinstance(base, str) else _base_path(spec)
                spec_file = (root / str(location)).resolve().relative_to(root.resolve()).as_posix()
                for path, item in sorted(spec["paths"].items()):
                    if not isinstance(item, dict):
                        continue
                    for verb in VERBS:
                        operation = item.get(verb)
                        if not isinstance(operation, dict) or not isinstance(operation.get("operationId"), str):
                            continue
                        operation_id = operation["operationId"]
                        controller = operation.get("x-openapi-router-controller") or item.get("x-openapi-router-controller")
                        handler = f"{controller}.{operation_id}" if isinstance(controller, str) else operation_id
                        out.append(Route(
                            prefix + str(path), verb.upper(), cg.index.canonical(handler), "connexion", spec_file,
                            _line(text, operation_id),
                        ))
    return out
