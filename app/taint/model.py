"""Frozen dataclasses: Kind, AccessPath, Fact, Step, Flow, Guard, Atom, FunctionSummary, Finding, TaintReport (plan §6.1)."""

from dataclasses import dataclass, field
from enum import StrEnum


class Kind(StrEnum):
    USER = "USER"
    OBJ_REF = "OBJ_REF"
    UNBOUND_OBJ = "UNBOUND_OBJ"


@dataclass(frozen=True, slots=True, order=True)
class Route:
    path: str
    method: str
    handler: str
    framework: str
    file: str
    line: int
    dependencies: tuple[str, ...] = ()
    safe: tuple[str, ...] = ()  # path parameters a route converter coerces (Django `<int:pk>`)


@dataclass(frozen=True, slots=True, order=True)
class Step:
    """One hop of an explanation; `assumed` marks propagation through an unmodeled call."""

    file: str
    line: int
    col: int
    role: str  # source param step call sink
    code: str
    note: str
    assumed: bool = False


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    kind: Kind
    cwe: int
    severity: str
    confidence: str
    endpoint: str
    function: str
    path: str
    line: int
    flow: tuple[Step, ...]
    fix_hint: str
    fingerprint: str
    tool: str = "Taint"
    label: str = ""  # authz: UNBOUND / AUTHN_ONLY / LATE / OPAQUE
    leaky: tuple[str, ...] = ()  # authz: the path-condition disjuncts that bind nothing


@dataclass(frozen=True, slots=True)
class TaintReport:
    engine_version: str
    models_hash: str
    assumptions: dict[str, object]
    findings: tuple[Finding, ...]
    parse_errors: tuple[tuple[str, str], ...]
    skipped_large: tuple[str, ...]
    limits: tuple[tuple[str, str], ...]  # (function, reason) where an analysis limit was hit
    stats: dict[str, int] = field(default_factory=dict)
    policy_hash: str = ""
    tool: str = "Taint"
