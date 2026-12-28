from security_toolkit.models import Finding, Severity

RULES = (
    ("Secure", Severity.MEDIUM, "It can be sent over unencrypted HTTP."),
    ("HttpOnly", Severity.LOW, "Page scripts can read it, so an XSS bug could steal it."),
    ("SameSite", Severity.LOW, "Cross-site sending is left to each browser's default."),
)


def parse_cookie(header: str) -> tuple[str, set[str]]:
    first, *rest = header.split(";")
    name, separator, _ = first.partition("=")
    attributes = {item.partition("=")[0].strip().lower() for item in rest} - {""}
    # with no "=" the whole thing is a value, never show it
    return (name.strip() if separator else "") or "(unnamed)", attributes


def check_cookies(headers: list[str]) -> list[Finding]:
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
