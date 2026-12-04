import ast

import pytest

from app.taint import TaintConfig, analyze_project
from app.taint.cfg import EXIT, build_cfg
from app.taint.consts import UNKNOWN, assumption_lookup, evaluate, prune


def _eval(source, names=None):
    names = names or {}
    return evaluate(ast.parse(source, mode="eval").body, lambda e: names.get(ast.unparse(e), UNKNOWN))


@pytest.mark.parametrize(
    ("source", "names", "expected"),
    [
        ("1 + 2 == 3", {}, True),
        ('mode == "fixed" and not allowed', {"mode": "vulnerable"}, False),
        ('mode == "vulnerable" and actor != "guest"', {"mode": "vulnerable"}, UNKNOWN),
        ('mode == "fixed" or True', {}, True),
        ('"a" in {"a", "b"}', {}, True),
        ('int("1") == 1', {}, True),
        ("not settings.DEBUG", {"settings.DEBUG": False}, True),
        ('f"/api/{v}"', {"v": "v1"}, "/api/v1"),
        ("x if flag else y", {"flag": True, "x": 1}, 1),
        ("unknown_name", {}, UNKNOWN),
        ('"abc"[1]', {}, "b"),
        ('"abc"[5]', {}, UNKNOWN),
        ("x[0]", {"x": "s"}, "s"),
        ("int(os.getenv('vulnerable', 1))", {}, UNKNOWN),
        ('"a" * 10**9', {}, UNKNOWN),
        ("2 ** 100000", {}, UNKNOWN),
        ("1 / 0", {}, UNKNOWN),
    ],
)
def test_evaluate(source, names, expected):
    result = _eval(source, names)
    if expected is UNKNOWN:
        assert result is UNKNOWN
    else:
        assert result == expected


def _pruned(cg, qualname, assume):
    fn = cg.functions[qualname]
    cfg = prune(build_cfg(fn.node), assumption_lookup(cg, fn, assume))
    return {(cfg.nodes[a].line, label) for a, _, label in cfg.edges if cfg.nodes[a].kind == "branch"}


LAB = {
    "lab.py": """
        def create(*, mode):
            def handler(allowed):
                if mode == "fixed" and not allowed:
                    raise PermissionError
                write()
                return 1
            return handler
        """
}


@pytest.mark.parametrize("assume", [{"mode": "vulnerable"}, {"lab.create.mode": "vulnerable"}])
def test_closure_parameter_assumption_prunes_deny_branch(make_project, assume):
    cg = make_project(LAB)
    assert _pruned(cg, "lab.create.<locals>.handler", assume) == {(4, "F")}


def test_unfolded_assumption_keeps_both_branches(make_project):
    cg = make_project(LAB)
    assert _pruned(cg, "lab.create.<locals>.handler", {"mode": "fixed"}) == {(4, "T"), (4, "F")}
    assert _pruned(cg, "lab.create.<locals>.handler", {}) == {(4, "T"), (4, "F")}


VAMPI_LIKE = {
    "app.py": """
        import os
        vuln = int(os.getenv('vulnerable', 1))
        """,
    "views.py": """
        from app import vuln

        def handler():
            if vuln:
                return 1
            return 0
        """,
}


def test_imported_global_needs_qualified_assumption(make_project):
    cg = make_project(VAMPI_LIKE)
    assert _pruned(cg, "views.handler", {"app.vuln": 1}) == {(5, "T")}
    assert _pruned(cg, "views.handler", {"app.vuln": 0}) == {(5, "F")}
    assert _pruned(cg, "views.handler", {}) == {(5, "T"), (5, "F")}
    assert _pruned(cg, "views.handler", {"vuln": 1}) == {(5, "T"), (5, "F")}


def test_module_literal_constant_folds_without_assumption(make_project):
    cg = make_project({
        "m.py": """
            DEBUG = False

            def handler():
                if DEBUG:
                    return 1
                return 0
            """
    })
    assert _pruned(cg, "m.handler", {}) == {(5, "F")}


def test_reassigned_module_name_is_not_constant(make_project):
    cg = make_project({
        "m.py": """
            DEBUG = False

            def enable():
                global DEBUG
                DEBUG = True

            def handler():
                if DEBUG:
                    return 1
                return 0
            """
    })
    assert _pruned(cg, "m.handler", {}) == {(9, "T"), (9, "F")}


def test_while_true_loses_exit_edge_and_dead_nodes_disconnect(make_project):
    cg = make_project({
        "m.py": """
            def worker(q):
                while True:
                    item = q.get()
                    if item is None:
                        return
            """
    })
    fn = cg.functions["m.worker"]
    cfg = prune(build_cfg(fn.node), assumption_lookup(cg, fn, {}))
    assert not any(b == EXIT and label == "F" for _, b, label in cfg.edges)
    assert any(b == EXIT for _, b, _ in cfg.edges)


def test_pruned_branch_body_is_unreachable(make_project):
    cg = make_project(LAB)
    fn = cg.functions["lab.create.<locals>.handler"]
    cfg = prune(build_cfg(fn.node), assumption_lookup(cg, fn, {"mode": "vulnerable"}))
    raise_node = next(n.id for n in cfg.nodes if n.line == 5)
    assert all(raise_node not in (a, b) for a, b, _ in cfg.edges)


def test_imported_global_assumption_end_to_end(tmp_path):
    """`from app import vuln` in a package module's static method: `assume app.vuln` decides the SQL sink."""
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "__init__.py").write_text("")
    (tmp_path / "app.py").write_text("import os\nvuln = int(os.getenv('vulnerable', 1))\n")
    (tmp_path / "models" / "user.py").write_text(
        "from sqlalchemy import text\nfrom flask import Flask, request\nfrom app import vuln\n\nweb = Flask(__name__)\n\n\n"
        "class User:\n    @staticmethod\n    def get(name):\n        if vuln:\n"
        "            return db.session.execute(text(f\"SELECT * FROM users WHERE name = '{name}'\"))\n        return None\n\n\n"
        "@web.get('/u')\ndef read():\n    return User.get(request.args['name'])\n"
    )
    found = {v: [f.rule_id for f in analyze_project(tmp_path, TaintConfig(assume={"app.vuln": v})).findings] for v in (0, 1)}
    assert found == {0: [], 1: ["injection.sql.sqlalchemy.text"]}
