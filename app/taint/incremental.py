"""Pre-push cache, changed-file detection, reverse invalidation (plan §10.3).

A function's cached result (returns, sink hits, limit) is reused when its own file,
the project skeleton (every signature, decorator, class body and module-level
statement, which is all that call resolution, routes and constant folding read
across files), its handler framework, and the digest of every callee summary it
applied are unchanged. A changed summary therefore re-analyzes exactly the callers
that read it, until nothing changes: the result equals a full scan. The cache is
JSON only and lives outside the scanned repository, so a committed cache file
cannot steer the gate.
"""

import ast
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from app.taint.loader import ModuleIndex
from app.taint.model import Step

_ZERO = "0" * 40
_GIT_TIMEOUT = 30


def digest(data: Any) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def default_cache_dir(root: Path) -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "aegis" / "taint" / digest(str(Path(root).resolve()))[:16]


def skeleton_digest(index: ModuleIndex) -> str:
    """Everything outside function bodies, plus `global` names declared inside them."""

    def header(node: ast.AST) -> list[Any]:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = sorted({n for g in ast.walk(node) if isinstance(g, ast.Global) for n in g.names})
            parts = [node.args, *node.decorator_list, *([node.returns] if node.returns else [])]
            return [type(node).__name__, node.name, [ast.dump(p) for p in parts], names]
        if isinstance(node, ast.ClassDef):
            parts = [*node.bases, *node.keywords, *node.decorator_list]
            return ["class", node.name, [ast.dump(p) for p in parts], [header(s) for s in node.body]]
        return [ast.dump(node)]

    return digest([[m.path, [header(s) for s in m.tree.body]] for m in sorted(index.modules.values(), key=lambda m: m.path)])


def _step(s: Step) -> list[Any]:
    return [s.file, s.line, s.col, s.role, s.code, s.note, s.assumed]


def encode_value(value: dict) -> list:
    return sorted([origin, raw, sorted(cleaned), [_step(s) for s in chain]] for (origin, raw, cleaned), chain in value.items())


def decode_value(data: list) -> dict:
    return {(origin, raw, frozenset(cleaned)): tuple(Step(*s) for s in chain) for origin, raw, cleaned, chain in data}


def encode_hits(hits: dict) -> list:
    return sorted(
        [list(key), [origin, raw, sorted(cleaned)], [_step(s) for s in chain], base, fn]
        for key, ((origin, raw, cleaned), chain, base, fn) in hits.items()
    )


def decode_hits(data: list) -> dict:
    return {
        tuple(key): ((origin, raw, frozenset(cleaned)), tuple(Step(*s) for s in chain), base, fn)
        for key, (origin, raw, cleaned), chain, base, fn in data
    }


def load(path: Path) -> dict[str, dict]:
    """Cached entries by function qualname; a missing or unreadable cache is empty (full scan)."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) and all(isinstance(v, dict) for v in data.values()) else {}


def save(path: Path, entries: dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries, sort_keys=True))
    tmp.replace(path)


def _git(root: Path, *args: str) -> str:
    git = shutil.which("git")
    if not git:
        raise FileNotFoundError("git executable not found")
    return subprocess.run(  # noqa: S603 - fixed git argv, no shell
        [git, "-C", str(root), *args], capture_output=True, text=True, check=True, timeout=_GIT_TIMEOUT,
    ).stdout


def changed_files(root: Path, push_refs: str | None) -> frozenset[str] | None:
    """Root-relative `.py` paths changed by the pushed refs (pre-push stdin), or None when unknown."""
    try:
        ranges = []
        for line in (push_refs or "").splitlines():
            parts = line.split()
            if len(parts) != 4 or parts[1] == _ZERO:
                continue
            local, remote = parts[1], parts[3]
            base = remote if remote != _ZERO else _git(root, "merge-base", local, "origin/HEAD").strip()
            ranges.append((base, local))
        if push_refs is None:
            ranges.append((_git(root, "merge-base", "HEAD", "@{upstream}").strip(), "HEAD"))
        out: set[str] = set()
        for base, local in ranges:
            out.update(_git(root, "diff", "--name-only", "--relative", base, local, "--", "*.py").split())
        return frozenset(out)
    except (OSError, subprocess.SubprocessError):
        return None
