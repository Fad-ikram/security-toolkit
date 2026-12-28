"""Command-line entry point."""

import argparse
import getpass
import sys
import warnings
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from security_toolkit import __version__
from security_toolkit.log_analyzer import detector
from security_toolkit.log_analyzer.parser import parse_file
from security_toolkit.password_analyzer.analyzer import analyze
from security_toolkit.reporting.html_report import render_html
from security_toolkit.reporting.json_report import render_json
from security_toolkit.reporting.report import Report
from security_toolkit.reporting.text_report import clean, render_findings
from security_toolkit.web_auditor import scanner

FORMATS = ("text", "json", "html")


def positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def build_parser() -> argparse.ArgumentParser:
    """Create the parser, with one subcommand per module."""
    parser = argparse.ArgumentParser(
        prog="security-toolkit",
        description="Basic, non-invasive security checks. Use only on systems you own "
        "or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    report = argparse.ArgumentParser(add_help=False)
    report.add_argument("--format", choices=FORMATS, default="text", help="output format")
    report.add_argument("--output", help="write the report to this new file")

    commands = parser.add_subparsers(dest="command", required=True)
    web = commands.add_parser("web", parents=[report], help="check a web configuration")
    web.add_argument("url")
    # No password argument on purpose: it would end up in shell history.
    secret = commands.add_parser("password", help="estimate password strength (hidden prompt)")
    secret.add_argument("--wordlist", help="also search a local list (plain text or .gz)")
    logs = commands.add_parser("logs", parents=[report], help="analyse an authentication log")
    logs.add_argument("path")
    logs.add_argument("--threshold", type=positive_int, default=5, help="failures (default 5)")
    logs.add_argument("--users", type=positive_int, default=4, help="accounts (default 4)")
    logs.add_argument("--window", type=positive_int, default=10, help="minutes (default 10)")
    return parser


def emit(report: Report, output_format: str, output: str | None) -> int:
    """Print the report or save it. An existing file is never overwritten."""
    if output_format == "json":
        content = render_json(report)
    elif output_format == "html":
        content = render_html(report)
        output = output or f"reports/{report.module}-{datetime.now():%Y%m%d-%H%M%S}.html"
    else:
        content = "\n\n".join(
            [clean(report.details), render_findings(report.findings), report.limitations[-1]]
        )
    if output is None:
        print(content)
        return 0
    path = Path(output)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError:
        print("Error: that file already exists. Choose another name.", file=sys.stderr)
        return 1
    except OSError:
        print("Error: could not write the report.", file=sys.stderr)
        return 1
    print(f"Report saved to {path}")
    return 0


def run_web(args: argparse.Namespace) -> int:
    """Scan one URL. Returns 1 if the scan could not run."""
    try:
        result = scanner.scan(args.url)
    except scanner.ScanError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    details = f"Visited: {' -> '.join(result.urls)} (status {result.status})"
    report = Report("web", result.urls[-1], details, result.findings, scanner.LIMITATIONS)
    return emit(report, args.format, args.output)


def run_password(wordlist: str | None) -> int:
    """Ask for a password without showing it, then print the estimate."""
    if wordlist and not Path(wordlist).is_file():
        print("Error: wordlist file not found. Check the path.", file=sys.stderr)
        return 1
    try:
        with warnings.catch_warnings():
            # If input cannot be hidden, stop instead of showing the password.
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Password to check (hidden): ")
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        print("\nCancelled: no hidden input was received.", file=sys.stderr)
        return 1
    if not password:
        print("Error: nothing was entered.", file=sys.stderr)
        return 1
    try:
        strength, findings = analyze(password, wordlist)
    except (OSError, EOFError):
        print("Error: could not read the wordlist file.", file=sys.stderr)
        return 1
    if wordlist:
        print(f"Also searched: {Path(wordlist).name}")
    print(f"Strength: {strength}\n")
    if findings:
        print(render_findings(findings))
    print("Local estimate only: Strong means it passed these checks, not that it is safe.")
    return 0


def run_logs(args: argparse.Namespace) -> int:
    """Analyse a log file."""
    try:
        events, lines = parse_file(args.path)
    except OSError:
        print("Error: could not read the log file. Check the path.", file=sys.stderr)
        return 1
    findings = detector.detect(events, args.threshold, args.users, args.window)
    details = f"Read {lines} lines, found {len(events)} login events."
    # Only the file name: a full path can reveal the computer's user name.
    report = Report("logs", Path(args.path).name, details, findings, detector.LIMITATIONS)
    return emit(report, args.format, args.output)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra:
        if args.command == "password":
            # Do not echo the extra text: it may be a real password.
            parser.error("never pass a password as an argument; you will be prompted")
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    if args.command == "password":
        return run_password(args.wordlist)
    if args.command == "web":
        return run_web(args)
    return run_logs(args)
