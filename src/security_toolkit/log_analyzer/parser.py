import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

# "Dec 20 09:00:00" or ISO timestamps
LINE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) "
    r"\S+ sshd(?:-session|-auth)?\[\d+\]: (?P<message>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
# the username is attacker controlled: being greedy, it leaves the last
# "from <ip>" (the one sshd wrote) for the address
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
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    now = datetime.now()
    when = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    return when.replace(year=now.year - 1) if when > now else when


def parse_lines(lines: Iterable[str]) -> tuple[list[Event], int]:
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
        # clients try several keys, so a refused key is not a failed login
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
