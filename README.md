# Python Security Toolkit

A command-line tool with three defensive checks:

- `web`: HTTPS use, security headers and cookie settings of one page
- `password`: strength of a password typed at a hidden prompt
- `logs`: suspicious login patterns in OpenSSH logs

Only use it on systems you own or are allowed to test.

## Install

Needs Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install .
```

## Usage

```bash
security-toolkit web https://example.com
security-toolkit web https://example.com --format html
security-toolkit password
security-toolkit password --wordlist /usr/share/wordlists/rockyou.txt.gz
security-toolkit logs examples/sample_logs.txt
security-toolkit logs examples/sample_logs.txt --format json
```

HTML reports are saved in `reports/`. Use `--output` to choose the file.

From the sample log:

```
[HIGH] Successful login after repeated failures: 'root' from 203.0.113.5
  Why:      The guessing may have worked.
  Evidence: success on line 10 at 09:01:10; 6 failures, lines 4-9, 2026-12-20 09:00:01 to 09:00:26
  Fix:      Confirm with the account owner, reset the password and review the session.
```

## How it fits together

```mermaid
flowchart LR
    cli[cli.py] --> web[web_auditor]
    cli --> pw[password_analyzer]
    cli --> logs[log_analyzer]
    web --> f[findings]
    pw --> f
    logs --> f
    f --> out[reporting: text, JSON, HTML]
```

## Development

```bash
pip install -e ".[dev]"
python -m ruff check .
python -m pytest
```

How the checks work, and what they miss: [docs/methodology.md](docs/methodology.md).
