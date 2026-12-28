"""Rule-based detection. A finding is a pattern to investigate, not proof of an attack."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import timedelta

from security_toolkit.log_analyzer.parser import Event
from security_toolkit.models import Finding, Severity

LIMITATIONS = (
    "Only OpenSSH logins are read.",
    "Slow guessing and attacks from many addresses can be missed.",
    "These are patterns to investigate, not proof of an attack.",
)


def peaks(events: list[Event], window: timedelta) -> tuple[list[Event], list[Event]]:
    """From time-sorted events, return two runs that fit in one window:
    the one with the most attempts and the one with the most accounts."""
    users: Counter[str] = Counter()
    start = 0
    most_attempts = most_users = (0, 0, 0)  # (score, start, end)
    for end, event in enumerate(events, 1):
        users[event.user] += 1
        while event.time - events[start].time > window:
            old = events[start].user
            users[old] -= 1
            if not users[old]:
                del users[old]
            start += 1
        most_attempts = max(most_attempts, (end - start, start, end))
        most_users = max(most_users, (len(users), start, end))
    return events[most_attempts[1] : most_attempts[2]], events[most_users[1] : most_users[2]]


def describe(run: list[Event]) -> str:
    """Evidence: how many failures, on which lines, and when."""
    first, last = run[0], run[-1]
    return (
        f"{len(run)} failures, lines {first.line}-{last.line}, "
        f"{first.time:%Y-%m-%d %H:%M:%S} to {last.time:%H:%M:%S}"
    )


def detect(
    events: list[Event], threshold: int = 5, users: int = 4, window_minutes: int = 10
) -> list[Finding]:
    window = timedelta(minutes=window_minutes)
    by_ip: defaultdict[str, list[Event]] = defaultdict(list)
    by_account: defaultdict[tuple[str, str], list[Event]] = defaultdict(list)
    ordered = sorted(events, key=lambda event: event.time)
    for event in ordered:
        if not event.success:
            by_ip[event.ip].append(event)
            by_account[event.ip, event.user].append(event)

    findings: list[Finding] = []

    def add(title: str, severity: Severity, why: str, evidence: str, fix: str) -> None:
        findings.append(Finding("logs", title, severity, why, evidence, fix))

    for (ip, user), attempts in by_account.items():
        run, _ = peaks(attempts, window)
        if len(run) >= threshold:
            add(
                f"Repeated failed logins from {ip} against '{user}'",
                Severity.MEDIUM,
                "This can be password guessing, or a program using an old password.",
                describe(run),
                "Check the source, limit attempts (for example with fail2ban), use SSH keys.",
            )
    for ip, attempts in by_ip.items():
        _, run = peaks(attempts, window)
        accounts = len({event.user for event in run})
        if accounts >= users:
            add(
                f"Possible password spraying from {ip}",
                Severity.MEDIUM,
                "One source trying many accounts can mean a few common passwords are tried.",
                f"{accounts} accounts; {describe(run)}",
                "Block the source if you do not know it, and check those accounts.",
            )
    times = {ip: [event.time for event in attempts] for ip, attempts in by_ip.items()}
    for event in ordered:
        if not event.success or event.ip not in times:
            continue
        low = bisect_left(times[event.ip], event.time - window)
        before = by_ip[event.ip][low : bisect_right(times[event.ip], event.time)]
        if len(before) >= threshold:
            add(
                f"Successful login after repeated failures: '{event.user}' from {event.ip}",
                Severity.HIGH,
                "The guessing may have worked.",
                f"success on line {event.line} at {event.time:%H:%M:%S}; {describe(before)}",
                "Confirm with the account owner, reset the password and review the session.",
            )
    return findings
