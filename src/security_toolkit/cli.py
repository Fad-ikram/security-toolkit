"""Command-line entry point."""

import argparse
import sys
from collections.abc import Sequence

from security_toolkit import __version__

FORMATS = ("text", "json", "html")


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
    commands.add_parser("password", help="estimate password strength (hidden prompt)")
    logs = commands.add_parser("logs", parents=[report], help="analyse an authentication log")
    logs.add_argument("path")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra:
        if args.command == "password":
            # Do not echo the extra text: it may be a real password.
            parser.error("never pass a password as an argument; you will be prompted")
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    print(f"'{args.command}' is not implemented yet.", file=sys.stderr)
    return 2
