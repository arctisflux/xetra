"""Core data models for Xetra.

Everything Xetra produces is built from these immutable-ish dataclasses so the
engine, reporters and tests share one vocabulary.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity, ordered from most to least urgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            "critical": 4,
            "high": 3,
            "medium": 2,
            "low": 1,
            "info": 0,
        }
        return order[self.value]


class Status(str, Enum):
    """Outcome of a single check against a single asset."""

    GAP = "gap"          # a weakness ARTEX could exploit was found
    OK = "ok"            # the asset is configured to resist this technique
    UNKNOWN = "unknown"  # not enough evidence to decide (reported, never silent)


@dataclass(frozen=True)
class Technique:
    """A defensive mirror of one ARTEX capability."""

    id: str
    phase: str
    name: str
    description: str
    mitre: tuple[str, ...]
    checks: tuple[str, ...]
    severity_hint: Severity


@dataclass
class Finding:
    """One result from one check against one owned asset."""

    check_id: str
    asset: str
    status: Status
    severity: Severity
    title: str
    detail: str
    technique_ids: tuple[str, ...] = ()
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def is_gap(self) -> bool:
        return self.status is Status.GAP


@dataclass
class Report:
    """The full assessment result."""

    generated_at: str
    scope_assets: list[str]
    findings: list[Finding]
    catalogue_version: int
    coverage: dict[str, bool] = field(default_factory=dict)  # technique_id -> exercised

    @property
    def gaps(self) -> list[Finding]:
        return [f for f in self.findings if f.is_gap]
