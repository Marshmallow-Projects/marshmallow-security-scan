import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    INFO = "INFO"


@dataclass
class Finding:
    check_name: str
    severity: Severity
    description: str
    detail: Optional[str] = None
    remediation: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "check": self.check_name,
            "severity": self.severity.value,
            "description": self.description,
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass
class Report:
    target: str
    scan_type: str
    findings: list[Finding] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z")
    elapsed: Optional[float] = None

    @property
    def summary(self) -> dict:
        return {
            "pass": sum(1 for f in self.findings if f.severity == Severity.PASS),
            "warn": sum(1 for f in self.findings if f.severity == Severity.WARN),
            "fail": sum(1 for f in self.findings if f.severity == Severity.FAIL),
            "info": sum(1 for f in self.findings if f.severity == Severity.INFO),
            "total": len(self.findings),
        }

    def to_dict(self) -> dict:
        d: dict = {
            "target": self.target,
            "scan_type": self.scan_type,
            "timestamp": self.timestamp,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.elapsed is not None:
            d["elapsed_seconds"] = round(self.elapsed, 3)
        return d
