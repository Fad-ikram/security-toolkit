"""Checks on Set-Cookie headers. Cookie values are never copied into findings."""

from security_toolkit.models import Finding, Severity

RULES = (
    ("Secure", Severity.MEDIUM, "It can be sent over unencrypted HTTP."),
    ("HttpOnly", Severity.LOW, "Page scripts can read it, so an XSS bug could steal it."),
    ("SameSite", Severity.LOW, "Cross-site sending is left to each browser's default."),
)


def parse_cookie(header: str) -> tuple[str, set[str]]:
    """Return the cookie's name and attribute names (lower-case). The value is dropped."""
    first, *rest = header.split(";")
    name, separator, _ = first.partition("=")
    attributes = {item.partition("=")[0].strip().lower() for item in rest} - {""}
    # Without "=", the whole text is a value, so it must not be used as a name.
    return (name.strip() if separator else "") or "(unnamed)", attributes


def check_cookies(headers: list[str]) -> list[Finding]:
    """Report each missing protection for each Set-Cookie header."""
    findings = []
    for header in headers:
        name, attributes = parse_cookie(header)
        evidence = f"attributes on '{name}': {', '.join(sorted(attributes)) or 'none'}"
        for attribute, severity, why in RULES:
            if attribute.lower() not in attributes:
                title = f"Cookie '{name}' has no {attribute} attribute"
                fix = f"Set {attribute}, unless the cookie must work without it."
                findings.append(Finding("web", title, severity, why, evidence, fix))
    return findings
