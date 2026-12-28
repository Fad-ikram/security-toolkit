# Python Security Toolkit

A command-line tool for three defensive checks: web security configuration,
password strength and authentication log analysis.

> Use it only on systems you own or have explicit permission to test.

## Status

Done: setup, web checker and password checker (phases 1 to 3).
Not built yet: log analyzer, JSON/HTML reports.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m ruff check .
python -m pytest
```

## Usage

```bash
security-toolkit web https://example.com
security-toolkit password      # asks for it at a hidden prompt
security-toolkit password --wordlist /usr/share/wordlists/rockyou.txt.gz   # Kali
```

It requests one page (following redirects) and reports on HTTPS use, five security
headers and cookie attributes. See `docs/methodology.md` for its limits.
