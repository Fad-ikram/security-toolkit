"""Plain-text output for the terminal."""

from security_toolkit.models import Finding, Severity

ORDER = [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def clean(text: str) -> str:
    """Replace control characters, so a server cannot send terminal escape codes."""
    return "".join(char if char.isprintable() else "?" for char in text)


def render_findings(findings: list[Finding]) -> str:
    """Format findings, most severe first."""
    lines = []
    for finding in sorted(findings, key=lambda item: ORDER.index(item.severity)):
        lines += [
            f"[{finding.severity.upper()}] {clean(finding.title)}",
            f"  Why:      {finding.description}",
            f"  Evidence: {clean(finding.evidence)}",
            f"  Fix:      {finding.recommendation}",
            "",
        ]
    lines.append(f"{len(findings)} finding(s).")
    return "\n".join(lines)
