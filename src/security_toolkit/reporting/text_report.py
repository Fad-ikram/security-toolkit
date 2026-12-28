from security_toolkit.models import Finding
from security_toolkit.reporting.report import ORDER


def clean(text: str) -> str:
    # strips terminal escape codes sent by servers or found in logs
    return "".join(char if char.isprintable() else "?" for char in text)


def render_findings(findings: list[Finding]) -> str:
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
