from dataclasses import dataclass, field
from datetime import datetime

from security_toolkit.models import Finding, Severity

ORDER = [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


@dataclass(frozen=True)
class Report:
    module: str
    target: str
    details: str
    findings: list[Finding]
    limitations: tuple[str, ...]
    created: str = field(default_factory=now)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda finding: ORDER.index(finding.severity))

    def summary(self) -> dict[str, int]:
        return {
            severity.value: sum(finding.severity == severity for finding in self.findings)
            for severity in ORDER
        }
