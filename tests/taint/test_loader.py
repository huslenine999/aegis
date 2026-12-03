import ast
import hashlib
import os

import pytest

from app.taint.callgraph import build_callgraph
from app.taint.cfg import build_cfg
from app.taint.consts import assumption_lookup, prune
from app.taint.dominance import Dominance
from app.taint.frameworks import discover_routes
from app.taint import TaintConfig, analyze_project
from app.taint.loader import load_project


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def test_module_names_follow_package_structure(tmp_path):
    _write(tmp_path, {
        "backend/app/__init__.py": "",
        "backend/app/api/__init__.py": "",
        "backend/app/api/main.py": "",
        "scripts/tool.py": "",
        "top.py": "",
    })
    index = load_project(tmp_path)
    assert sorted(index.modules) == ["app", "app.api", "app.api.main", "tool", "top"]
    assert index.modules["app.api"].path == "backend/app/api/__init__.py"
    assert index.modules["app.api"].is_package


def test_imports_relative_aliased_and_function_local(tmp_path):
    _write(tmp_path, {
        "pkg/__init__.py": "from .util import helper as exported\n",
        "pkg/util.py": "def helper(): pass\n",
        "pkg/sub/__init__.py": "",
        "pkg/sub/mod.py": (
            "import os.path\nimport json as j\nfrom .. import util\nfrom ..util import helper as h\n"
            "def f():\n    from pkg.util import helper as local\n"
        ),
    })
    index = load_project(tmp_path)
    assert index.imports["pkg.sub.mod"] == {
        "os": "os", "j": "json", "util": "pkg.util", "h": "pkg.util.helper", "local": "pkg.util.helper",
    }
    assert index.canonical("pkg.exported") == "pkg.util.helper"
    assert index.canonical("pkg.sub.mod.h") == "pkg.util.helper"
    assert index.canonical("json.dumps") == "json.dumps"


def test_star_import_uses_all_or_public_top_level_names(tmp_path):
    _write(tmp_path, {
        "a.py": "__all__ = ['x']\nx = 1\ny = 2\n",
        "b.py": "def f(): pass\nclass C: pass\nZ = 1\n_private = 2\n",
        "c.py": "from a import *\nfrom b import *\n",
    })
    index = load_project(tmp_path)
    assert index.imports["c"] == {"x": "a.x", "f": "b.f", "C": "b.C", "Z": "b.Z"}


def test_parse_errors_large_files_and_skipped_dirs(tmp_path):
    _write(tmp_path, {
        "ok.py": "x = 1\n",
        "broken.py": "def (:\n",
        "big.py": "x = 1\n" * 100,
        "node_modules/dep/m.py": "",
        ".venv/lib/m.py": "",
        "env/pyvenv.cfg": "",
        "env/lib/m.py": "",
        "vendor/third.py": "",
    })
    os.symlink(tmp_path / "ok.py", tmp_path / "link.py")
    index = load_project(tmp_path, exclude_paths=("vendor",), max_file_bytes=200)
    assert sorted(index.modules) == ["ok"]
    assert [path for path, _ in index.parse_errors] == ["broken.py"]
    assert index.skipped_large == ("big.py",)
    assert index.modules["ok"].sha256 == hashlib.sha256(b"x = 1\n").hexdigest()


def test_deeply_nested_source_is_a_parse_error_not_a_crash(tmp_path):
    _write(tmp_path, {"deep.py": "x = " + "(" * 5000 + "1" + ")" * 5000 + "\n"})
    index = load_project(tmp_path)
    assert index.modules == {}
    assert [path for path, _ in index.parse_errors] == ["deep.py"]


@pytest.mark.parametrize("name", ["pygoat", "VAmPI", "dvpwa", "microblog", "full-stack-fastapi-template"])
def test_frontend_survives_pinned_python_repositories(repo, name):
    index = load_project(repo(name))
    assert index.modules
    assert all(isinstance(path, str) and message for path, message in index.parse_errors)
    cg = build_callgraph(index)
    discover_routes(cg)
    assert sum(len(scc) for scc in cg.sccs()) == len(cg.functions)
    for fn in cg.functions.values():
        cfg = prune(build_cfg(fn.node), assumption_lookup(cg, fn, {}))
        Dominance(cfg)


@pytest.mark.parametrize("name", ["pygoat", "dvpwa"])
def test_engine_survives_heldout_repositories(repo, name):
    """P5: held-out targets run end to end; no label checks (plan §13.1)."""
    report = analyze_project(repo(name), TaintConfig())
    assert report.stats["routes"] > 0
    assert all(isinstance(path, str) and message for path, message in report.parse_errors)


def test_pep758_unparenthesized_except_parses(tmp_path):
    source = (
        "try:\n    pass\nexcept ValueError, KeyError:\n    pass\n"
        "try:\n    pass\nexcept* OSError, mod.Err:  # note\n    pass\n"
    )
    _write(tmp_path, {"m.py": source, "broken.py": "except A, B:\n"})
    index = load_project(tmp_path)
    handlers = [n for n in ast.walk(index.modules["m"].tree) if isinstance(n, ast.ExceptHandler)]
    assert [ast.unparse(h.type) for h in handlers] == ["(ValueError, KeyError)", "(OSError, mod.Err)"]
    assert index.modules["m"].sha256 == hashlib.sha256(source.encode()).hexdigest()
    assert [path for path, _ in index.parse_errors] == ["broken.py"]
