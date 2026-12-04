"""File discovery, size limits, hashing, parse errors, ModuleIndex and import resolution (plan §6.2)."""

import ast
import hashlib
import os
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".aegis", ".tox", ".nox", ".venv", "venv", "node_modules", "site-packages",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
})
_CANONICAL_HOPS = 16


@dataclass(frozen=True, slots=True)
class Module:
    name: str
    path: str
    sha256: str
    tree: ast.Module
    is_package: bool

    @property
    def package(self) -> str:
        return self.name if self.is_package else self.name.rpartition(".")[0]


@dataclass(slots=True)
class ModuleIndex:
    root: Path
    modules: dict[str, Module] = field(default_factory=dict)
    imports: dict[str, dict[str, str]] = field(default_factory=dict)
    defined: dict[str, frozenset[str]] = field(default_factory=dict)
    namespaces: dict[str, str] = field(default_factory=dict)  # PEP 420 dotted path from the root -> module name
    parse_errors: tuple[tuple[str, str], ...] = ()
    skipped_large: tuple[str, ...] = ()

    def canonical(self, qual: str) -> str:
        """Follow re-exports until `qual` names the module that defines it."""
        for _ in range(_CANONICAL_HOPS):
            parts = qual.split(".")
            for cut in range(len(parts), 0, -1):
                module = ".".join(parts[:cut])
                module = self.namespaces.get(module, module)
                if module in self.modules:
                    break
            else:
                return qual
            rest = parts[cut:]
            qual = ".".join([module, *rest])
            if not rest or rest[0] in self.defined[module] or rest[0] not in self.imports[module]:
                return qual
            target = ".".join([self.imports[module][rest[0]], *rest[1:]])
            if target == qual:
                return qual
            qual = target
        return qual


def _python_files(root: Path, exclude: tuple[str, ...]) -> list[PurePosixPath]:
    excluded = [PurePosixPath(e) for e in exclude]
    found = []
    for directory, dirs, files in os.walk(root):
        base = Path(directory)
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP_DIRS and not (base / d).is_symlink() and not (base / d / "pyvenv.cfg").exists()
        )
        for name in sorted(files):
            path = base / name
            if name.endswith(".py") and not path.is_symlink():
                rel = PurePosixPath(path.relative_to(root).as_posix())
                if not any(rel == e or e in rel.parents for e in excluded):
                    found.append(rel)
    return found


def _module_name(rel: PurePosixPath, package_dirs: set[PurePosixPath], root: Path) -> str:
    parts = list(rel.with_suffix("").parts)
    start = len(parts) - 1
    while start > 0 and PurePosixPath(*parts[:start]) in package_dirs:
        start -= 1
    name = parts[start:]
    if name[-1] == "__init__":
        name = name[:-1]
    return ".".join(name) or root.name


def _defined(tree: ast.Module) -> frozenset[str]:
    names: set[str] = set()
    todo: list[ast.AST] = list(tree.body)
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Lambda)):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        todo.extend(ast.iter_child_nodes(node))
    return frozenset(names)


def _absolute(module: Module, target: str | None, level: int) -> str:
    if not level:
        return target or ""
    package = module.package.split(".") if module.package else []
    base = package[: len(package) - (level - 1)]
    return ".".join([*base, *([target] if target else [])])


def _star_names(index: ModuleIndex, target: str) -> list[str]:
    module = index.modules.get(target)
    if module is None:
        return []
    for node in module.tree.body:
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
            and isinstance(node.value, (ast.List, ast.Tuple))
        ):
            return [e.value for e in node.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return sorted(name for name in index.defined[target] if not name.startswith("_"))


def _imports(index: ModuleIndex, module: Module) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.partition(".")[0]
                out.setdefault(alias.asname or root, alias.name if alias.asname else root)
        elif isinstance(node, ast.ImportFrom):
            base = _absolute(module, node.module, node.level)
            for alias in node.names:
                if alias.name == "*":
                    for name in _star_names(index, base):
                        out.setdefault(name, f"{base}.{name}")
                else:
                    out.setdefault(alias.asname or alias.name, f"{base}.{alias.name}" if base else alias.name)
    return out


_PEP758 = re.compile(rb"^([ \t]*except\*?[ \t]+)([^\s(#][^:#\n]*,[^:#\n]*?)([ \t]*:)", re.M)


def _parse(data: bytes, filename: str) -> ast.Module:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(data, filename=filename)


def load_project(root: Path, *, exclude_paths: tuple[str, ...] = (), max_file_bytes: int = 1_000_000) -> ModuleIndex:
    """Parse every Python file under `root` without importing or executing any of it."""
    root = Path(root)
    files = _python_files(root, exclude_paths)
    package_dirs = {rel.parent for rel in files if rel.name == "__init__.py"}
    index = ModuleIndex(root)
    errors: list[tuple[str, str]] = []
    large: list[str] = []
    for rel in files:
        path = root / rel
        if path.stat().st_size > max_file_bytes:
            large.append(str(rel))
            continue
        data = path.read_bytes()
        try:
            tree = _parse(data, str(rel))
        except SyntaxError as exc:
            try:  # PEP 758 (3.14) `except A, B:` is the parenthesized form without parentheses
                tree = _parse(_PEP758.sub(rb"\1(\2)\3", data), str(rel))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                errors.append((str(rel), f"{type(exc).__name__}: {exc}"))
                continue
        except (ValueError, RecursionError, MemoryError) as exc:
            errors.append((str(rel), f"{type(exc).__name__}: {exc}"))
            continue
        name = _module_name(rel, package_dirs, root)
        if name in index.modules:
            name = ".".join(rel.with_suffix("").parts)
        index.modules[name] = Module(name, str(rel), hashlib.sha256(data).hexdigest(), tree, rel.name == "__init__.py")
        index.defined[name] = _defined(tree)
        index.namespaces[".".join(rel.with_suffix("").parts).removesuffix(".__init__")] = name
    index.namespaces = {path: name for path, name in index.namespaces.items() if path != name and path not in index.modules}
    for name, module in index.modules.items():
        index.imports[name] = _imports(index, module)
    index.parse_errors = tuple(errors)
    index.skipped_large = tuple(large)
    return index
