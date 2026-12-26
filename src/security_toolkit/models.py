"""Shared data model: every module reports its results as Finding objects."""

from dataclasses import asdict, dataclass
from enum import StrEnum


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Finding:
    """One observation produced by a module."""

    module: str
    title: str
    severity: Severity
    description: str
    evidence: str
    recommendation: str

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-serialisable representation."""
        return asdict(self)
