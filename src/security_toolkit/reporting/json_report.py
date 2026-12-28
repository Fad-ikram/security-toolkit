"""JSON output, for other programs."""

import json

from security_toolkit import __version__
from security_toolkit.reporting.report import Report


def render_json(report: Report) -> str:
    data = {
        "tool": f"security-toolkit {__version__}",
        "module": report.module,
        "target": report.target,
        "created": report.created,
        "details": report.details,
        "summary": report.summary(),
        "findings": [finding.to_dict() for finding in report.sorted_findings()],
        "limitations": list(report.limitations),
    }
    return json.dumps(data, indent=2)
