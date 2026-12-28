import json
from pathlib import Path

from security_toolkit.cli import main
from security_toolkit.models import Finding, Severity
from security_toolkit.reporting.html_report import render_html
from security_toolkit.reporting.json_report import render_json
from security_toolkit.reporting.report import Report

SAMPLE = Path(__file__).parents[1] / "examples" / "sample_logs.txt"
EVIL = "<script>alert(1)</script>"


def make_report():
    finding = Finding("logs", f"user {EVIL}", Severity.HIGH, "why", EVIL, "fix")
    return Report("logs", "ssh.log", "details", [finding], ("limit",))


def test_html_escapes_text_from_outside():
    page = render_html(make_report())
    assert EVIL not in page
    assert "&lt;script&gt;" in page


def test_json_has_a_summary_and_the_findings():
    data = json.loads(render_json(make_report()))
    assert data["summary"] == {"high": 1, "medium": 0, "low": 0, "info": 0}
    assert data["findings"][0]["recommendation"] == "fix"


def test_html_report_is_saved_and_never_overwritten(tmp_path, capsys):
    target = tmp_path / "out.html"
    arguments = ["logs", str(SAMPLE), "--format", "html", "--output", str(target)]
    assert main(arguments) == 0
    assert "password spraying" in target.read_text("utf-8")
    assert main(arguments) == 1
    assert "already exists" in capsys.readouterr().err
