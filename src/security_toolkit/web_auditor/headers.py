"""Checks on HTTPS use and response headers. Pure functions: no network here."""

import re
from collections.abc import Mapping
from itertools import pairwise

from security_toolkit.models import Finding, Severity

SIX_MONTHS = 15_768_000  # seconds


def check_https(urls: list[str]) -> list[Finding]:
    """Check the chain of addresses, from the first request to the final page."""
    chain = " -> ".join(urls)
    if urls[-1].startswith("http://"):
        title, severity = "Page is served without HTTPS", Severity.HIGH
    elif any(a.startswith("https://") and b.startswith("http://") for a, b in pairwise(urls)):
        title, severity = "Redirect passes through plain HTTP", Severity.MEDIUM
    else:
        return []
    why = "Anyone on the network path can read or change unencrypted traffic."
    fix = "Serve every step over HTTPS and redirect HTTP to HTTPS."
    return [Finding("web", title, severity, why, chain, fix)]


def parse_csp(policy: str) -> dict[str, list[str]]:
    """Split a Content-Security-Policy into {directive: sources}."""
    directives: dict[str, list[str]] = {}
    for part in re.split(r"[;,]", policy):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), words[1:])
    return directives


def check_headers(url: str, headers: Mapping[str, str]) -> list[Finding]:
    """Check the security headers of the final page."""
    sent = {name.lower(): value.strip() for name, value in headers.items()}
    findings: list[Finding] = []

    def add(title: str, severity: Severity, why: str, header: str, fix: str) -> None:
        evidence = f"{header}: {sent.get(header.lower(), '(not sent)')}"
        findings.append(Finding("web", title, severity, why, evidence, fix))

    if url.startswith("https://"):
        hsts = sent.get("strict-transport-security", "")
        match = re.search(r'max-age\s*=\s*"?(\d+)', hsts, re.IGNORECASE)
        age = int(match.group(1)) if match else 0
        if age < SIX_MONTHS:
            add(
                "HSTS is missing or disabled" if age == 0 else "HSTS lifetime is short",
                Severity.MEDIUM if age == 0 else Severity.LOW,
                "Without it, a browser may still try plain HTTP first.",
                "Strict-Transport-Security",
                "Send max-age=31536000 once HTTPS works on the whole site.",
            )

    csp = parse_csp(sent.get("content-security-policy", ""))
    if not csp:
        add(
            "Content-Security-Policy is missing",
            Severity.MEDIUM,
            "A policy limits where scripts load from, which reduces the damage of XSS.",
            "Content-Security-Policy",
            "Add a policy; test it first in report-only mode.",
        )

    if sent.get("x-content-type-options", "").split(",")[0].strip().lower() != "nosniff":
        add(
            "X-Content-Type-Options is not nosniff",
            Severity.LOW,
            "The browser may guess a file's type and treat it as something else.",
            "X-Content-Type-Options",
            "Send X-Content-Type-Options: nosniff.",
        )

    ancestors = csp.get("frame-ancestors")  # overrides X-Frame-Options when present
    if ancestors is None:
        protected = sent.get("x-frame-options", "").lower() in {"deny", "sameorigin"}
    else:
        protected = "*" not in ancestors
    if not protected:
        add(
            "No protection against framing (clickjacking)",
            Severity.MEDIUM,
            "Another site could load this page in a hidden frame to trick clicks.",
            "X-Frame-Options" if ancestors is None else "Content-Security-Policy",
            "Use CSP frame-ancestors 'none', or X-Frame-Options: DENY.",
        )

    referrer = sent.get("referrer-policy", "").split(",")[-1].strip().lower()
    if not referrer:
        add(
            "Referrer-Policy is not set",
            Severity.INFO,
            "Current browsers already default to a fairly safe policy.",
            "Referrer-Policy",
            "Set strict-origin-when-cross-origin to make the choice explicit.",
        )
    elif referrer == "unsafe-url":
        add(
            "Referrer-Policy leaks full URLs",
            Severity.MEDIUM,
            "Full addresses, including query strings, are sent to other sites.",
            "Referrer-Policy",
            "Use strict-origin-when-cross-origin.",
        )
    return findings
