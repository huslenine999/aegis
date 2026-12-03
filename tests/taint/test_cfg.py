import ast
import textwrap
from collections import Counter

import pytest

from app.taint.cfg import ENTRY, EXIT, RAISE, build_cfg
from app.taint.dominance import Dominance

_LETTER = {"stmt": "s", "branch": "b", "loop": "l", "handler": "h", "case": "c", "with_exit": "w", "expr": "e"}


def _cfg(source: str):
    tree = ast.parse(textwrap.dedent(source).lstrip("\n"))
    return build_cfg(tree.body[0])


def _labels(cfg) -> dict[int, str]:
    fixed = {ENTRY: "entry", EXIT: "exit", RAISE: "raise"}
    plain = {n.id: f"{_LETTER[n.kind]}{n.line}" for n in cfg.nodes if n.id not in fixed}
    counts = Counter(plain.values())
    by_id = {n.id: n for n in cfg.nodes}
    return fixed | {i: label if counts[label] == 1 else f"{label}.{by_id[i].col}" for i, label in plain.items()}


def _edges(cfg) -> set[str]:
    names = _labels(cfg)
    return {f"{names[a]}>{names[b]}" + (f":{label}" if label else "") for a, b, label in cfg.edges}


def _idoms(cfg) -> set[str]:
    names = _labels(cfg)
    dom = Dominance(cfg)
    return {f"{names[n]}={names[i]}" for n, i in enumerate(dom.idom) if i is not None and n != ENTRY}


CASES = {
    "straight": (
        """
        def f(x):
            a = 1
            return a
        """,
        "entry>s2 s2>s3 s3>exit",
        "s2=entry s3=s2 exit=s3",
    ),
    "if_else": (
        """
        def f(x):
            if x:
                a = 1
            else:
                a = 2
            return a
        """,
        "entry>b2 b2>s3:T b2>s5:F s3>s6 s5>s6 s6>exit",
        "b2=entry s3=b2 s5=b2 s6=b2 exit=s6",
    ),
    "guard_raise": (
        """
        def f(x):
            if not x:
                raise ValueError
            return x
        """,
        "entry>b2 b2>s3:T s3>raise:exc b2>s4:F s4>exit",
        "b2=entry s3=b2 raise=s3 s4=b2 exit=s4",
    ),
    "elif": (
        """
        def f(x):
            if x == 1:
                return 1
            elif x == 2:
                return 2
            return 3
        """,
        "entry>b2 b2>s3:T s3>exit b2>b4:F b4>s5:T s5>exit b4>s6:F s6>exit",
        "b2=entry s3=b2 b4=b2 s5=b4 s6=b4 exit=b2",
    ),
    "while_break_continue_else": (
        """
        def f(x):
            while x:
                if x > 5:
                    break
                if x < 0:
                    continue
                x -= 1
            else:
                x = 0
            return x
        """,
        "entry>b2 b2>b3:T b3>s4:T s4>s10 b3>b5:F b5>s6:T s6>b2 b5>s7:F s7>b2 b2>s9:F s9>s10 s10>exit",
        "b2=entry b3=b2 s4=b3 b5=b3 s6=b5 s7=b5 s9=b2 s10=b2 exit=s10",
    ),
    "for": (
        """
        def f(xs):
            total = 0
            for x in xs:
                total += x
            return total
        """,
        "entry>s2 s2>l3 l3>s4:T s4>l3 l3>s5:F s5>exit",
        "s2=entry l3=s2 s4=l3 s5=l3 exit=s5",
    ),
    "try_except_else": (
        """
        def f(x):
            try:
                a = g(x)
            except KeyError:
                a = 0
            else:
                a += 1
            return a
        """,
        "entry>s3 s3>h4:exc h4>s5 s3>s7 s7>s8 s5>s8 s8>exit",
        "s3=entry h4=s3 s5=h4 s7=s3 s8=s3 exit=s8",
    ),
    "try_finally_return": (
        """
        def f(x):
            try:
                return g(x)
            finally:
                cleanup()
        """,
        "entry>s3 s3>s5 s5>exit",
        "s3=entry s5=s3 exit=s5",
    ),
    "try_except_finally_reraise": (
        """
        def f(x):
            try:
                a = g(x)
            except Exception:
                raise RuntimeError()
            finally:
                cleanup()
            return a
        """,
        "entry>s3 s3>h4:exc h4>s5 s3>s7 s5>s7:exc s7>raise:exc s7>s8 s8>exit",
        "s3=entry h4=s3 s5=h4 s7=s3 raise=s7 s8=s7 exit=s8",
    ),
    "with": (
        """
        def f(x):
            with open(x) as fh:
                data = fh.read()
            return data
        """,
        "entry>s2 s2>s3 s3>w2 w2>s4 s4>exit",
        "s2=entry s3=s2 w2=s3 s4=w2 exit=s4",
    ),
    "async": (
        """
        async def f(x):
            async with x.lock:
                async for item in x.items():
                    await x.handle(item)
            return await x.done()
        """,
        "entry>s2 s2>l3 l3>s4:T s4>l3 l3>w2:F w2>s5 s5>exit",
        "s2=entry l3=s2 s4=l3 w2=l3 s5=w2 exit=s5",
    ),
    "match": (
        """
        def f(cmd):
            match cmd:
                case "a":
                    return 1
                case {"k": v} if v > 0:
                    return v
                case _:
                    return 0
        """,
        "entry>s2 s2>c3 c3>s4:T s4>exit c3>c5:F c5>b5:T b5>s6:T s6>exit c5>c7:F b5>c7:F c7>s8:T s8>exit",
        "s2=entry c3=s2 s4=c3 c5=c3 b5=c5 s6=b5 c7=c5 s8=c7 exit=c3",
    ),
    "assert": (
        """
        def f(x):
            assert x > 0
            return x
        """,
        "entry>b2 b2>raise:F b2>s3:T s3>exit",
        "b2=entry raise=b2 s3=b2 exit=s3",
    ),
    "conditional_expression": (
        """
        def f(mode, actor, doc):
            leak = {"d": doc} if mode == "vulnerable" and actor != "guest" else {}
            return leak
        """,
        "entry>b2 b2>e2.11:T b2>e2.72:F e2.11>s2 e2.72>s2 s2>s3 s3>exit",
        "b2=entry e2.11=b2 e2.72=b2 s2=b2 s3=s2 exit=s3",
    ),
    "comprehension_filter": (
        """
        def f(docs, actor):
            return [d for d in docs if may_read(actor, d)]
        """,
        "entry>l2 l2>b2:T b2>l2:F b2>e2:T e2>l2 l2>s2:F s2>exit",
        "l2=entry b2=l2 e2=b2 s2=l2 exit=s2",
    ),
    "comprehension_nested": (
        """
        def f(rows):
            return {k: v for row in rows for k, v in row.items() if v}
        """,
        "entry>l2.28 l2.28>l2.45:T l2.45>l2.28:F l2.45>b2:T b2>l2.45:F b2>e2.12:T e2.12>e2.15 e2.15>l2.45 "
        "l2.28>s2:F s2>exit",
        "l2.28=entry l2.45=l2.28 b2=l2.45 e2.12=b2 e2.15=e2.12 s2=l2.28 exit=s2",
    ),
    "nested_def_and_lambda_are_separate": (
        """
        def f(x):
            def g(y):
                return y
            h = lambda z: z if z else 0
            return g(h(x))
        """,
        "entry>s2 s2>s4 s4>s5 s5>exit",
        "s2=entry s4=s2 s5=s4 exit=s5",
    ),
    "break_through_finally": (
        """
        def f(xs):
            for x in xs:
                try:
                    if x:
                        break
                finally:
                    log(x)
            return 1
        """,
        "entry>l2 l2>b4:T b4>s5:T b4>s7:F s5>s7 s7>l2 s7>s8 l2>s8:F s8>exit",
        "l2=entry b4=l2 s5=b4 s7=b4 s8=l2 exit=s8",
    ),
    "dead_code_after_return": (
        """
        def f(x):
            if x:
                return 1
                x = 2
            return 0
        """,
        "entry>b2 b2>s3:T s3>exit b2>s5:F s5>exit",
        "b2=entry s3=b2 s5=b2 exit=b2",
    ),
    "while_true": (
        """
        def f(q):
            while True:
                item = q.get()
                if item is None:
                    return
                q.done(item)
        """,
        "entry>b2 b2>s3:T s3>b4 b4>s5:T s5>exit b4>s6:F s6>b2 b2>exit:F",
        "b2=entry s3=b2 b4=s3 s5=b4 s6=b4 exit=b2",
    ),
    "try_handlers_catch_all": (
        """
        def f(x):
            try:
                if x:
                    raise KeyError
                y = 1
            except KeyError:
                y = 2
            except Exception:
                y = 3
            return y
        """,
        "entry>b3 b3>h6:exc b3>h8:exc b3>s4:T s4>h6:exc s4>h8:exc b3>s5:F s5>h6:exc s5>h8:exc "
        "h6>s7 h8>s9 s5>s10 s7>s10 s9>s10 s10>exit",
        "b3=entry s4=b3 s5=b3 h6=b3 h8=b3 s7=h6 s9=h8 s10=b3 exit=s10",
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_cfg_and_dominator_goldens(name):
    source, edges, idoms = CASES[name]
    cfg = _cfg(source)
    assert _edges(cfg) == set(edges.split())
    assert _idoms(cfg) == set(idoms.split())


def _node(cfg, label):
    return next(i for i, name in _labels(cfg).items() if name == label)


def test_allow_region_of_deny_guard():
    cfg = _cfg(CASES["guard_raise"][0])
    dom = Dominance(cfg)
    guard = _node(cfg, "b2")
    assert dom.allow_region(guard, "F") == {_node(cfg, "s4"), EXIT}
    assert dom.allow_region(guard, "T") == {_node(cfg, "s3"), RAISE}


def test_allow_region_stops_at_join():
    cfg = _cfg(CASES["if_else"][0])
    assert Dominance(cfg).allow_region(_node(cfg, "b2"), "T") == {_node(cfg, "s3")}


def test_allow_region_of_conditional_expression():
    cfg = _cfg(CASES["conditional_expression"][0])
    assert Dominance(cfg).allow_region(_node(cfg, "b2"), "T") == {_node(cfg, "e2.11")}


def test_check_after_write_post_dominates_but_does_not_dominate():
    cfg = _cfg(
        """
        def f(allowed):
            write()
            if not allowed:
                raise PermissionError
            return 1
        """
    )
    dom = Dominance(cfg)
    write, check = _node(cfg, "s2"), _node(cfg, "b3")
    assert dom.post_dominates(check, write)
    assert not dom.dominates(check, write)
    assert dom.dominates(write, check)


def test_post_dominance_with_two_exits():
    cfg = _cfg(CASES["guard_raise"][0])
    dom = Dominance(cfg)
    assert not dom.post_dominates(_node(cfg, "s4"), _node(cfg, "b2"))
    assert dom.post_dominates(EXIT, _node(cfg, "s4"))


def test_unreachable_node_is_not_dominated():
    cfg = _cfg(CASES["dead_code_after_return"][0])
    dom = Dominance(cfg)
    dead = _node(cfg, "s4")
    assert dom.idom[dead] is None
    assert not dom.dominates(ENTRY, dead)


def test_module_and_lambda_bodies():
    module = ast.parse("import os\nif os.name:\n    x = 1\n")
    assert _edges(build_cfg(module)) == {"entry>s1", "s1>b2", "b2>s3:T", "b2>exit:F", "s3>exit"}
    lam = ast.parse("f = lambda z: [z if z else 0]").body[0].value
    assert _edges(build_cfg(lam)) == {
        "entry>b1", "b1>e1.15:T", "b1>e1.27:F", "e1.15>e1.14", "e1.27>e1.14", "e1.14>exit",
    }
