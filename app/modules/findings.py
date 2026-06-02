"""Shared finding and report types for scan modules."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    """Single security observation with structured evidence."""

    module: str
    severity: str
    title: str
    detail: str
    recommendation: str
    url: str
    check_id: str = ""
    cwe: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    target: str
    module: str
    findings: list[Finding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "module": self.module,
            "findings": [f.to_dict() for f in self.findings],
            "meta": self.meta,
        }
