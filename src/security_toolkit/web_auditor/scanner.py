"""Fetch one page with an ordinary GET request and run the web checks on it."""

from dataclasses import dataclass
from urllib.parse import urlsplit

import requests

from security_toolkit import __version__
from security_toolkit.models import Finding, Severity
from security_toolkit.web_auditor.cookies import check_cookies
from security_toolkit.web_auditor.headers import check_headers, check_https

TIMEOUT_SECONDS = 10
LIMITATIONS = (
    "One page only, as sent to this tool; other pages can differ.",
    "The strength of a Content-Security-Policy is not judged.",
    "Policies in HTML meta tags and cookies set by JavaScript are not read.",
    "These are configuration observations, not proof that a site can be attacked.",
)


class ScanError(Exception):
    """The target could not be scanned. The message is safe to show."""


@dataclass(frozen=True)
class ScanResult:
    status: int
    urls: list[str]  # every address visited, first to last
    findings: list[Finding]


def validate_url(url: str) -> str:
    """Accept only plain http(s) URLs that carry no credentials."""
    try:
        parts = urlsplit(url)
    except ValueError as error:
        raise ScanError("that is not a valid URL") from error
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScanError("enter a full URL that starts with http:// or https://")
    if parts.username or parts.password:
        raise ScanError("remove the username or password from the URL")
    return url


def without_query(url: str) -> str:
    """Drop the query and fragment, which can hold tokens."""
    return urlsplit(url)._replace(query="", fragment="").geturl()


def fetch(url: str) -> requests.Response:
    """Make the request. Certificates are verified and the page body is not downloaded."""
    agent = {"User-Agent": f"security-toolkit/{__version__}"}
    try:
        with requests.get(url, headers=agent, timeout=TIMEOUT_SECONDS, stream=True) as response:
            return response
    except requests.exceptions.SSLError as error:
        raise ScanError("secure connection failed (often an invalid certificate)") from error
    except requests.exceptions.Timeout as error:
        raise ScanError("the server took too long to answer") from error
    except requests.exceptions.TooManyRedirects as error:
        raise ScanError("too many redirects") from error
    except requests.exceptions.ConnectionError as error:
        raise ScanError("could not connect; check the address and your network") from error
    except requests.exceptions.RequestException as error:
        raise ScanError("the request failed") from error


def scan(url: str) -> ScanResult:
    """Scan one address and return what was found."""
    response = fetch(validate_url(url))
    hops = [*response.history, response]
    urls = [without_query(hop.url) for hop in hops]
    findings = check_https(urls)
    if response.status_code >= 400:
        findings.append(
            Finding(
                "web",
                f"Server answered with status {response.status_code}",
                Severity.INFO,
                "These results describe an error page, which can differ from the real one.",
                urls[-1],
                "Try the address of a page that loads normally.",
            )
        )
    findings += check_headers(urls[-1], response.headers)
    # response.headers merges repeated Set-Cookie headers, so read the raw ones.
    findings += check_cookies([c for hop in hops for c in hop.raw.headers.getlist("Set-Cookie")])
    return ScanResult(response.status_code, urls, list(dict.fromkeys(findings)))
