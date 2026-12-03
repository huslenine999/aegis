"""Frozen dataclasses: Kind, AccessPath, Fact, Step, Flow, Guard, Atom, FunctionSummary, Finding, TaintReport (plan §6.1)."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True, order=True)
class Route:
    path: str
    method: str
    handler: str
    framework: str
    file: str
    line: int
    dependencies: tuple[str, ...] = ()
