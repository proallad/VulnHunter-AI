
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


FindingStatus = Literal[
    "CONFIRMED",
    "POTENTIAL",
    "OBSERVED",
]

ModuleStatus = Literal[
    "COMPLETED",
    "PARTIAL",
    "SKIPPED",
    "ERROR",
]


@dataclass
class SecurityFinding:
    module: str
    title: str
    severity: str
    status: FindingStatus
    confidence: float
    evidence: dict[str, Any]
    recommendation: str
    verification: dict[str, Any] = field(
        default_factory=lambda: {
            "passed": False,
            "method": None,
            "evidence_id": None,
        }
    )
    cvss_vector: str | None = None
    cvss_score: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ModuleExecution:
    module: str
    status: ModuleStatus
    checks_performed: list[str] = field(
        default_factory=list
    )
    reason: str = ""
    finding_count: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SecurityAssessment:
    target_url: str
    findings: list[SecurityFinding] = field(
        default_factory=list
    )
    modules: list[ModuleExecution] = field(
        default_factory=list
    )
    created_at: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    def add_finding(self, finding: SecurityFinding):
        if finding.status == "CONFIRMED":
            verification = finding.verification

            if not (
                verification.get("passed") is True
                and verification.get("evidence_id")
                and verification.get("method")
            ):
                raise ValueError(
                    "CONFIRMED requires verification proof"
                )

        self.findings.append(finding)

    def add_module(self, module: ModuleExecution):
        self.modules.append(module)

    def to_dict(self) -> dict:
        return {
            "target_url": self.target_url,
            "created_at": self.created_at,
            "findings": [
                f.to_dict() for f in self.findings
            ],
            "module_results": [
                m.to_dict() for m in self.modules
            ],
            "summary": {
                "confirmed": sum(
                    f.status == "CONFIRMED"
                    for f in self.findings
                ),
                "potential": sum(
                    f.status == "POTENTIAL"
                    for f in self.findings
                ),
                "observed": sum(
                    f.status == "OBSERVED"
                    for f in self.findings
                ),
                "completed_modules": sum(
                    m.status == "COMPLETED"
                    for m in self.modules
                ),
                "partial_modules": sum(
                    m.status == "PARTIAL"
                    for m in self.modules
                ),
                "skipped_modules": sum(
                    m.status == "SKIPPED"
                    for m in self.modules
                ),
                "error_modules": sum(
                    m.status == "ERROR"
                    for m in self.modules
                ),
            },
        }
