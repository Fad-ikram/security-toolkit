import json

from security_toolkit.models import Finding, Severity


def test_finding_serialises_to_plain_json():
    finding = Finding("web", "Title", Severity.LOW, "desc", "evidence", "fix")
    assert json.loads(json.dumps(finding.to_dict()))["severity"] == "low"
