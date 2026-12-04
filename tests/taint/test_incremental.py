"""Incremental mode (plan §10.3): cached results equal a full scan after any edit sequence."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.taint import TaintConfig, analyze_project, incremental
from app.taint.engine import _Analysis
from app.taint.report import to_json

FIXTURES = Path(__file__).parent / "fixtures" / "injection"

# Each slot is one place in a three-file app where an edit can happen; a state picks one variant per slot.
SLOTS: dict[str, tuple[str, ...]] = {
    # insert / remove / move a guard around the sink call in the handler
    "guard": (
        "    rows = db.run(conn, helpers.prep(q))\n",
        "    if not q.isdigit():\n        abort(400)\n    rows = db.run(conn, helpers.prep(q))\n",
        "    rows = db.run(conn, helpers.prep(q))\n    if not q.isdigit():\n        abort(400)\n",
    ),
    # rename the helper the handler calls (the call site keeps the old name)
    "name": ("prep", "prepare", "prep"),
    # add a call: the helper passes through, sanitizes, or calls a second helper
    "call": ("    return value.strip()\n", "    return int(value)\n", "    return wrap(value)\n"),
    # the sink is concatenated, parameterized, or moved one helper deeper
    "sink": (
        '    return conn.execute("SELECT * FROM t WHERE v = \'" + value + "\'")\n',
        '    return conn.execute("SELECT * FROM t WHERE v = ?", (value,))\n',
        "    return deeper(conn, value)\n",
    ),
    # add a route in another module
    "route": ("", '@app.get("/extra/<q>")\n', '@app.post("/extra/<q>")\n'),
    # register a handler from a function body in another module (not visible in the skeleton)
    "register": (
        "    return None\n",
        "    app.add_url_rule('/plain/<q>', view_func=extra.plain)\n",
        "    app.add_url_rule('/plain/<q>', view_func=extra.other)\n",
    ),
    # authz: an object fetched by a path parameter, with or without an ownership check
    "owner": (
        "    return DOCS[doc_id]\n",
        '    doc = DOCS[doc_id]\n    if doc["owner"] != current_user.id:\n        abort(403)\n    return doc\n',
        '    doc = DOCS[doc_id]\n    if current_user.is_authenticated:\n        return doc\n    abort(401)\n',
    ),
}


def render(state: dict[str, int]) -> dict[str, str]:
    v = {slot: SLOTS[slot][state[slot]] for slot in SLOTS}
    return {
        "app.py": (
            "import sqlite3\nfrom flask import Flask, abort, request\nfrom flask_login import current_user\n"
            "import db\nimport helpers\n\napp = Flask(__name__)\nDOCS = {}\n\n\n"
            '@app.get("/t")\ndef search():\n    conn = sqlite3.connect("t.db")\n    q = request.args["q"]\n'
            f"{v['guard']}    return {{'rows': rows}}\n\n\n"
            f'@app.get("/docs/<doc_id>")\ndef read_doc(doc_id):\n{v["owner"]}\n\ndef register():\n    import extra\n{v["register"]}'
        ),
        "helpers.py": (
            f"def {v['name']}(value):\n{v['call']}\n\ndef wrap(value):\n    return '%' + value\n"
        ),
        "db.py": (
            "import sqlite3\n\n\ndef deeper(conn: sqlite3.Connection, value):\n"
            "    return conn.execute(\"SELECT \" + value)\n\n\n"
            f"def run(conn: sqlite3.Connection, value):\n{v['sink']}"
        ),
        "extra.py": (
            "import db\nimport sqlite3\nfrom app import app\n\n\n"
            f"{v['route']}def extra(q):\n    return db.run(sqlite3.connect('t.db'), q)\n\n\n"
            "def plain(q):\n    return db.run(sqlite3.connect('t.db'), q)\n\n\n"
            "def other(q):\n    return db.run(sqlite3.connect('t.db'), q)\n"
        ),
    }


def write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).write_text(text)


edits = st.lists(st.tuples(st.sampled_from(sorted(SLOTS)), st.integers(0, 2)), min_size=1, max_size=4)


@settings(
    max_examples=int(os.environ.get("AEGIS_TAINT_INCREMENTAL_EXAMPLES", "200")),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(edits)
def test_incremental_equals_full_after_random_edits(sequence):
    with tempfile.TemporaryDirectory() as tmp:
        root, cache = Path(tmp) / "repo", Path(tmp) / "cache"
        root.mkdir()
        state = dict.fromkeys(SLOTS, 0)
        write(root, render(state))
        analyze_project(root, TaintConfig(), cache_dir=cache)
        for slot, variant in sequence:
            state[slot] = variant
            write(root, render(state))
            incremental_report = to_json(analyze_project(root, TaintConfig(), cache_dir=cache))
            assert incremental_report == to_json(analyze_project(root, TaintConfig()))


def test_unchanged_project_reuses_every_summary_and_an_edit_reanalyzes_only_affected(tmp_path, monkeypatch):
    root, cache = tmp_path / "repo", tmp_path / "cache"
    root.mkdir()
    state = dict.fromkeys(SLOTS, 0)
    write(root, render(state))
    analyzed: list[str] = []
    original = _Analysis.run

    def counting(self):
        analyzed.append(self.fn.qualname)
        return original(self)

    monkeypatch.setattr(_Analysis, "run", counting)
    full = to_json(analyze_project(root, TaintConfig(), cache_dir=cache))
    total = len(analyzed)
    analyzed.clear()
    assert to_json(analyze_project(root, TaintConfig(), cache_dir=cache)) == full
    assert analyzed == []
    (root / "helpers.py").write_text(render(state)["helpers.py"].replace("'%' + value", "'#' + value"))
    analyze_project(root, TaintConfig(), cache_dir=cache)
    # helpers.wrap changed but no caller applies it: only its own module re-runs
    assert analyzed and set(analyzed) <= {"helpers", "helpers.prep", "helpers.wrap"} and len(analyzed) < total


def test_corrupt_cache_falls_back_to_a_full_scan(tmp_path):
    root, cache = tmp_path / "repo", tmp_path / "cache"
    root.mkdir()
    write(root, render(dict.fromkeys(SLOTS, 0)))
    full = to_json(analyze_project(root, TaintConfig()))
    analyze_project(root, TaintConfig(), cache_dir=cache)
    for path in cache.iterdir():
        path.write_text("{not json")
    assert to_json(analyze_project(root, TaintConfig(), cache_dir=cache)) == full
    for path in cache.iterdir():
        path.write_text('{"search": {"base": 1}}')
    assert to_json(analyze_project(root, TaintConfig(), cache_dir=cache)) == full


def test_default_cache_dir_is_outside_the_scanned_repository(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    path = incremental.default_cache_dir(tmp_path / "repo")
    assert path.is_relative_to(tmp_path / "xdg" / "aegis" / "taint")


def test_limits_in_changed_files_are_counted(tmp_path):
    shutil.copy(FIXTURES / "sql_recursion.py", tmp_path / "app.py")
    config = TaintConfig(max_summary_iterations=1)
    assert analyze_project(tmp_path, config, changed=frozenset({"app.py"})).stats["changed_limits"] > 0
    assert analyze_project(tmp_path, config, changed=frozenset({"other.py"})).stats["changed_limits"] == 0
    assert "changed_limits" not in analyze_project(tmp_path, config).stats


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def test_changed_files_from_pre_push_refs(tmp_path):
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "pkg" / "a.py").write_text("x = 1\n")
    (repo / "readme.md").write_text("hi\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "one")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "pkg" / "a.py").write_text("x = 2\n")
    (repo / "pkg" / "b.py").write_text("y = 1\n")
    (repo / "readme.md").write_text("bye\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "two")
    head = _git(repo, "rev-parse", "HEAD")
    refs = f"refs/heads/main {head} refs/heads/main {base}\n"
    assert incremental.changed_files(repo, refs) == {"pkg/a.py", "pkg/b.py"}
    assert incremental.changed_files(repo / "pkg", refs) == {"a.py", "b.py"}
    assert incremental.changed_files(repo, f"refs/heads/x {'0' * 40} refs/heads/x {base}\n") == frozenset()
    # a new branch with no origin/HEAD and no upstream: unknown, so the caller scans in full
    assert incremental.changed_files(repo, f"refs/heads/main {head} refs/heads/main {'0' * 40}\n") is None
    assert incremental.changed_files(repo, None) is None
