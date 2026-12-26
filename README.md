# Python Security Toolkit

A command-line tool for three defensive checks: web security configuration,
password strength and authentication log analysis.

> Use it only on systems you own or have explicit permission to test.

## Status

Phase 1 of 6 is done (setup, shared finding model, CLI skeleton).
The three commands do not perform checks yet.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check . && pytest
security-toolkit --help
```
