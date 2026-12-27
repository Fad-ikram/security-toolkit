import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_toolkit.cli import main
from security_toolkit.models import Severity
from security_toolkit.reporting.text_report import clean
from security_toolkit.web_auditor.cookies import check_cookies
from security_toolkit.web_auditor.headers import check_headers, check_https
from security_toolkit.web_auditor.scanner import ScanError, scan, validate_url

GOOD = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302 if self.path == "/" else 200)
        if self.path == "/":
            self.send_header("Location", "/home?token=abc")
            self.send_header("Set-Cookie", "first=1")
        else:
            self.send_header("Set-Cookie", "second=2; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Set-Cookie", "third=3; Path=/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.setenv(name, "127.0.0.1")


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}/"
    httpd.shutdown()
    httpd.server_close()


def test_good_headers_give_no_findings():
    assert check_headers("https://a.test/", GOOD) == []


def test_missing_headers_are_reported():
    titles = " ".join(f.title for f in check_headers("https://a.test/", {}))
    for word in ("HSTS", "Security-Policy", "Content-Type", "framing", "Referrer"):
        assert word in titles


def test_redirect_through_http_is_reported():
    [finding] = check_https(["https://a.test/", "http://a.test/", "https://a.test/x"])
    assert finding.severity == Severity.MEDIUM


def test_cookie_values_never_appear():
    findings = check_cookies(["sid=TOPSECRET; Path=/", "TOPSECRET2"])
    assert len(findings) == 6
    assert "TOPSECRET" not in repr(findings)


@pytest.mark.parametrize("url", ["example.com", "ftp://a.test", "http://[x", "http://u:p@a.test"])
def test_bad_urls_are_refused(url):
    with pytest.raises(ScanError):
        validate_url(url)


def test_scan_reads_every_cookie_across_a_redirect(server):
    result = scan(server)
    titles = " ".join(f.title for f in result.findings)
    assert "'first'" in titles and "'third'" in titles and "'second'" not in titles
    assert result.urls[-1].endswith("/home")  # the query string is removed


def test_connection_failure_is_a_clean_error(capsys):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert main(["web", f"http://127.0.0.1:{port}/"]) == 1
    assert "could not connect" in capsys.readouterr().err


def test_control_characters_are_neutralised():
    assert clean("a\x1b[31mb") == "a?[31mb"
