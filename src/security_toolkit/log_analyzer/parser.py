"""Read OpenSSH password and key logins from authentication log lines."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

# Traditional "Dec 20 09:00:00" or ISO "2026-12-20T09:00:00+01:00" timestamps.
LINE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) "
    r"\S+ sshd(?:-session|-auth)?\[\d+\]: (?P<message>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
# The user name is chosen by whoever connects. The greedy (?P<user>.*) makes sure the
# address is the last one on the line, which sshd wrote itself.
LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) "
    r"for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?::.*)?$"
)


@dataclass(frozen=True)
class Event:
    line: int
    time: datetime
    user: str
    ip: str
    success: bool


def parse_time(text: str) -> datetime:
    """Return the local wall-clock time. Old-style stamps have no year, so one is assumed."""
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    now = datetime.now()
    when = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    return when.replace(year=now.year - 1) if when > now else when


def parse_lines(lines: Iterable[str]) -> tuple[list[Event], int]:
    """Return the login events and the number of lines read. Other lines are skipped."""
    events: list[Event] = []
    total = 0
    for total, line in enumerate(lines, 1):
        found = LINE.match(line.rstrip("\r\n"))
        if not found:
            continue
        message, times = found["message"], 1
        if repeat := REPEATED.match(message):
            times, message = min(int(repeat[1]), 1000), repeat[2]
        login = LOGIN.match(message)
        # A refused key is normal while a client tries its keys, so it is not a failure.
        if not login or message.startswith("Failed publickey"):
            continue
        try:
            when = parse_time(found["time"])
        except ValueError:
            continue
        success = login["result"] == "Accepted"
        events += [Event(total, when, login["user"], login["ip"], success)] * times
    return events, total


def parse_file(path: str) -> tuple[list[Event], int]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle)
