from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, List
import datetime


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
    findings: List[Finding] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z"
    )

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
        return {
            "target": self.target,
            "scan_type": self.scan_type,
            "timestamp": self.timestamp,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }
