"""Dominators and post-dominators, Cooper-Harvey-Kennedy (plan §6.4)."""

from collections.abc import Sequence

from app.taint.cfg import CFG, ENTRY, EXIT, RAISE


def immediate_dominators(succ: Sequence[Sequence[int]], entry: int) -> list[int | None]:
    """Iterative algorithm of Cooper, Harvey and Kennedy; unreachable nodes get None."""
    seen = [False] * len(succ)
    seen[entry] = True
    postorder: list[int] = []
    stack = [(entry, iter(succ[entry]))]
    while stack:
        node, successors = stack[-1]
        for nxt in successors:
            if not seen[nxt]:
                seen[nxt] = True
                stack.append((nxt, iter(succ[nxt])))
                break
        else:
            stack.pop()
            postorder.append(node)
    order = postorder[::-1]
    rank = {node: i for i, node in enumerate(order)}
    preds: list[list[int]] = [[] for _ in succ]
    for node in order:
        for nxt in succ[node]:
            preds[nxt].append(node)
    idom: list[int | None] = [None] * len(succ)
    idom[entry] = entry

    def intersect(a: int, b: int) -> int:
        while a != b:
            while rank[a] > rank[b]:
                a = idom[a]  # type: ignore[assignment]
            while rank[b] > rank[a]:
                b = idom[b]  # type: ignore[assignment]
        return a

    changed = True
    while changed:
        changed = False
        for node in order[1:]:
            new: int | None = None
            for pred in preds[node]:
                if idom[pred] is not None:
                    new = pred if new is None else intersect(pred, new)
            if idom[node] != new:
                idom[node] = new
                changed = True
    return idom


def _chain(idom: Sequence[int | None], a: int, b: int) -> bool:
    current: int | None = b
    while current is not None:
        if current == a:
            return True
        if idom[current] == current:
            return False
        current = idom[current]
    return False


class Dominance:
    def __init__(self, cfg: CFG) -> None:
        self.cfg = cfg
        self.succ = cfg.successors()
        self.idom = immediate_dominators(self.succ, ENTRY)
        size = len(self.succ)
        reverse: list[list[int]] = [[] for _ in range(size + 1)]
        for a, b, _ in cfg.edges:
            reverse[b].append(a)
        reverse[size] = [EXIT, RAISE]
        self.ipdom = immediate_dominators(reverse, size)  # index `size` is the virtual exit

    def dominates(self, a: int, b: int) -> bool:
        return _chain(self.idom, a, b)

    def post_dominates(self, a: int, b: int) -> bool:
        return _chain(self.ipdom, a, b)

    def allow_region(self, guard: int, polarity: str) -> frozenset[int]:
        """Nodes reached only through `guard`'s `polarity` out-edge (the edge, split by a virtual node, dominates them)."""
        size = len(self.succ)
        targets = [b for a, b, label in self.cfg.edges if a == guard and label == polarity]
        if not targets:
            return frozenset()
        succ = [list(s) for s in self.succ] + [targets]
        succ[guard] = [b for a, b, label in self.cfg.edges if a == guard and label != polarity] + [size]
        idom = immediate_dominators(succ, ENTRY)
        return frozenset(node for node in range(size) if _chain(idom, size, node))
