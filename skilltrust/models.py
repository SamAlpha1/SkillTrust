"""Core data models for SkillTrust."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def penalty(self) -> int:
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 12,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
        }[self]


@dataclass(frozen=True)
class Finding:
    id: str
    severity: Severity
    file: str
    line: int
    message: str
    evidence: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScanResult:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(f.severity.penalty for f in self.findings))

    @property
    def grade(self) -> str:
        score = self.score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    @property
    def counts(self) -> dict[str, int]:
        result = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "grade": self.grade,
            "summary": self.counts,
            "findings": [finding.to_dict() for finding in self.findings],
        }
