def _callees(cg, caller):
    return {call.callee for call in cg.calls if call.caller == caller and call.callee}


def test_closures_resolve_to_nested_functions(make_project):
    cg = make_project({
        "lab.py": """
            def create(mode):
                def document_for(i):
                    return i

                def may_read(actor, doc):
                    return actor == doc

                def handler(i):
                    doc = document_for(i)
                    return may_read("a", doc)
                return handler
            """
    })
    assert _callees(cg, "lab.create.<locals>.handler") == {
        "lab.create.<locals>.document_for", "lab.create.<locals>.may_read",
    }


def test_module_defs_imports_and_reexports(make_project):
    cg = make_project({
        "pkg/__init__.py": "from .util import helper\n",
        "pkg/util.py": "def helper():\n    pass\n",
        "main.py": """
            import pkg.util as u
            from pkg import helper
            import json

            def local():
                pass

            def run():
                local()
                helper()
                u.helper()
                json.dumps({})
            """,
    })
    assert _callees(cg, "main.run") == {"main.local", "pkg.util.helper"}
    external = [call for call in cg.calls if call.caller == "main.run" and call.callee is None]
    assert [call.note for call in external] == ["external:json.dumps"]


def test_methods_mro_typed_receivers_and_super(make_project):
    cg = make_project({
        "base.py": """
            class Base:
                def save(self):
                    pass

                def check(self):
                    pass
            """,
        "svc.py": """
            from base import Base

            class Service(Base):
                def __init__(self):
                    pass

                def check(self):
                    super().check()

                def run(self):
                    self.save()
                    self.check()

            default = Service()

            def handler(svc: Service):
                svc.run()
                other = Service()
                other.save()
                default.check()
            """,
    })
    assert _callees(cg, "svc.Service.run") == {"base.Base.save", "svc.Service.check"}
    assert _callees(cg, "svc.Service.check") == {"base.Base.check"}
    assert _callees(cg, "svc.handler") == {"svc.Service.run", "svc.Service.__init__", "base.Base.save", "svc.Service.check"}
    assert cg.mro("svc.Service") == ["svc.Service", "base.Base"]


def test_mro_is_c3_and_survives_cycles(make_project):
    cg = make_project({
        "m.py": """
            class A: pass
            class B(A): pass
            class C(A): pass
            class D(B, C): pass
            class X(Y): pass
            class Y(X): pass
            """
    })
    assert cg.mro("m.D") == ["m.D", "m.B", "m.C", "m.A"]
    assert cg.mro("m.X")[0] == "m.X"


def test_partial_and_bound_aliases(make_project):
    cg = make_project({
        "m.py": """
            import functools
            from functools import partial

            def helper(a, b):
                pass

            class C:
                def m(self):
                    pass

            def run():
                p = functools.partial(helper, 1)
                p(2)
                partial(helper)(1, 2)
                obj = C()
                bound = obj.m
                bound()
            """
    })
    assert _callees(cg, "m.run") == {"m.helper", "m.C.m"}


def test_decorators_recorded_and_project_decorator_is_an_edge(make_project):
    cg = make_project({
        "m.py": """
            from flask_login import login_required

            def audited(f):
                return f

            @audited
            @login_required
            def view():
                pass
            """
    })
    assert cg.functions["m.view"].decorators == ("m.audited", "flask_login.login_required")
    assert _callees(cg, "m.view") == {"m.audited"}


def test_fastapi_depends_default_and_annotated_alias(make_project):
    cg = make_project({
        "deps.py": """
            from typing import Annotated
            from fastapi import Depends

            def get_db():
                pass

            def get_user(db=Depends(get_db)):
                pass

            CurrentUser = Annotated[dict, Depends(get_user)]
            """,
        "routes.py": """
            from fastapi import Depends, Security
            from deps import CurrentUser, get_db

            def handler(user: CurrentUser, db=Depends(get_db), other=Security(get_db)):
                pass
            """,
    })
    assert cg.functions["routes.handler"].dependencies == ("deps.get_user", "deps.get_db", "deps.get_db")
    assert cg.functions["deps.get_user"].dependencies == ("deps.get_db",)
    assert _callees(cg, "routes.handler") == {"deps.get_user", "deps.get_db"}


def test_sccs_are_bottom_up_and_group_recursion(make_project):
    cg = make_project({
        "m.py": """
            def leaf():
                pass

            def a(n):
                return b(n - 1)

            def b(n):
                leaf()
                return a(n)

            def top():
                a(3)
            """
    })
    order = [scc for scc in cg.sccs() if not scc[0] == "m"]
    position = {name: i for i, scc in enumerate(order) for name in scc}
    assert ("m.a", "m.b") in order
    assert position["m.leaf"] < position["m.a"] < position["m.top"]
    assert cg.reverse()["m.leaf"] == ("m.b",)


def test_unresolved_dynamic_call_is_recorded(make_project):
    cg = make_project({
        "m.py": """
            def run(handlers, name):
                handlers[name]()
                getattr(handlers, name)()
            """
    })
    notes = sorted(call.note for call in cg.calls if call.caller == "m.run")
    assert notes == ["builtin:builtins.getattr", "dynamic", "dynamic"]
