"""Estimate password strength locally. The password is never stored, logged or sent."""

import gzip
import re
from enum import StrEnum
from importlib.resources import files
from pathlib import Path

from security_toolkit.models import Finding, Severity

COMMON = frozenset(files(__package__).joinpath("common_passwords.txt").read_text("utf-8").split())
# Alphabet, digits, then QWERTY and AZERTY keyboard rows.
SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "azertyuiop",
    "qsdfghjklm",
    "wxcvbn",
)
LOOKALIKES = str.maketrans("@013457$!", "aoieastsi")


class Strength(StrEnum):
    WEAK = "Weak"
    MODERATE = "Moderate"
    STRONG = "Strong"


def is_common(text: str) -> bool:
    """Match the list, also with look-alike characters or digits and symbols added at the end."""
    base = re.sub(r"[^a-z]+$", "", text)
    return any(
        item in COMMON
        for item in (text, text.translate(LOOKALIKES), base, base.translate(LOOKALIKES))
    )


def is_patterned(text: str) -> bool:
    """True for repeated blocks, very few distinct characters, or mostly sequences."""
    if re.fullmatch(r"(.+?)\1+", text) or len(set(text)) < 5:
        return True
    remaining, start = 0, 0
    while start < len(text):
        for end in range(len(text), start + 3, -1):  # longest run of 4 or more first
            chunk = text[start:end]
            if any(chunk in row or chunk in row[::-1] for row in SEQUENCES):
                start = end
                break
        else:
            remaining, start = remaining + 1, start + 1
    return remaining < 4


def in_wordlist(password: str, path: str) -> bool:
    """Search a local list (one password per line, plain or .gz) without loading it all."""
    wanted = {password.encode(), password.lower().encode()}
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as lines:  # bytes: some lists are not valid UTF-8
        return any(line.rstrip(b"\r\n") in wanted for line in lines)


def analyze(password: str, wordlist: str | None = None) -> tuple[Strength, list[Finding]]:
    """Return the category and the reasons. Findings never contain the password."""
    lowered = password.lower()
    findings: list[Finding] = []

    def add(title: str, severity: Severity, why: str, evidence: str, fix: str) -> None:
        findings.append(Finding("password", title, severity, why, evidence, fix))

    if is_common(lowered):
        add(
            "Based on a common password",
            Severity.HIGH,
            "Attackers try these first.",
            "matched the local common-password list",
            "Choose something unrelated to it.",
        )
    if is_patterned(lowered):
        add(
            "Predictable pattern",
            Severity.HIGH,
            "Repeats and sequences are easy to guess.",
            "repetition or a keyboard/number sequence",
            "Use unrelated words instead.",
        )
    if wordlist and in_wordlist(password, wordlist):
        add(
            "Found in your wordlist",
            Severity.HIGH,
            "Attackers try the entries of such lists.",
            f"matched an entry in {Path(wordlist).name}",
            "Choose one that is in no leaked list.",
        )
    if len(password) < 15:
        add(
            "Too short" if len(password) < 8 else "Could be longer",
            Severity.HIGH if len(password) < 8 else Severity.MEDIUM,
            "Length is the simplest way to make guessing harder.",
            f"{len(password)} characters",
            "Use 15 or more, for example several random words.",
        )

    if any(finding.severity == Severity.HIGH for finding in findings):
        return Strength.WEAK, findings
    return (Strength.MODERATE if findings else Strength.STRONG), findings
