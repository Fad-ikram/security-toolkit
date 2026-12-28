import getpass
import gzip

import pytest

from security_toolkit.cli import main
from security_toolkit.password_analyzer.analyzer import Strength, analyze


@pytest.mark.parametrize(
    "value",
    [
        "Ab1!",
        "P@ssw0rd123!",
        "azerty2026",
        "qwertyuiop123456",
        "abcabcabcabcabc",
        "aaaaaaaaaaaaaaab",
    ],
)
def test_weak_passwords(value):
    assert analyze(value)[0] == Strength.WEAK


def test_length_decides_between_moderate_and_strong():
    assert analyze("tulip-Vm9q")[0] == Strength.MODERATE
    assert analyze("violet kettle orbit lamp") == (Strength.STRONG, [])


def test_password_never_reaches_the_output(monkeypatch, capsys):
    canary = "Zx-canary-91!"
    monkeypatch.setattr(getpass, "getpass", lambda prompt: canary)
    assert main(["password"]) == 0
    captured = capsys.readouterr()
    assert "Strength: Moderate" in captured.out
    assert canary not in captured.out + captured.err


@pytest.mark.parametrize("name", ["list.txt", "list.txt.gz"])
def test_wordlist_match_makes_a_password_weak(tmp_path, name):
    path = tmp_path / name
    opener = gzip.open if name.endswith(".gz") else open
    with opener(path, "wb") as file:
        file.write(b"caf\xe9\niloveyouforever\r\n")
    strength, findings = analyze("ILoveYouForever", str(path))
    assert strength == Strength.WEAK
    assert "iloveyouforever" not in repr(findings).lower()
    assert analyze("violet kettle orbit lamp", str(path)) == (Strength.STRONG, [])


def test_missing_wordlist_is_reported_before_asking(monkeypatch, capsys):
    monkeypatch.setattr(getpass, "getpass", lambda prompt: pytest.fail("should not ask"))
    assert main(["password", "--wordlist", "no-such-file"]) == 1
    assert "not found" in capsys.readouterr().err
