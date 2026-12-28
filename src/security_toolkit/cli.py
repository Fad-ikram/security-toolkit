"""Command-line entry point."""

import argparse
import getpass
import sys
import warnings
from collections.abc import Sequence
from pathlib import Path

from security_toolkit import __version__
from security_toolkit.log_analyzer.detector import detect
from security_toolkit.log_analyzer.parser import parse_file
from security_toolkit.password_analyzer.analyzer import analyze
from security_toolkit.reporting.text_report import clean, render_findings
from security_toolkit.web_auditor.scanner import ScanError, scan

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
    report.add_argument("--output", help="write the report to this file")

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


def run_web(args: argparse.Namespace) -> int:
    """Scan one URL and print the findings. Returns 1 if the scan could not run."""
    if args.format != "text" or args.output:
        print("JSON/HTML reports arrive in Phase 5: drop --format/--output.", file=sys.stderr)
        return 2
    try:
        result = scan(args.url)
    except ScanError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"Visited: {clean(' -> '.join(result.urls))} (status {result.status})\n")
    print(render_findings(result.findings))
    print("These are configuration observations, not proof that a site can be attacked.")
    return 0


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
    """Analyse a log file and print suspicious patterns."""
    if args.format != "text" or args.output:
        print("JSON/HTML reports arrive in Phase 5: drop --format/--output.", file=sys.stderr)
        return 2
    try:
        events, lines = parse_file(args.path)
    except OSError:
        print("Error: could not read the log file. Check the path.", file=sys.stderr)
        return 1
    print(f"Read {lines} lines, found {len(events)} login events.\n")
    if events:
        print(render_findings(detect(events, args.threshold, args.users, args.window)))
        print("These are patterns to investigate, not proof of an attack.")
    return 0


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
