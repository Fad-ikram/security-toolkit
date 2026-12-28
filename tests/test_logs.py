from pathlib import Path

from security_toolkit.cli import main
from security_toolkit.log_analyzer.detector import detect
from security_toolkit.log_analyzer.parser import parse_lines

SAMPLE = Path(__file__).parents[1] / "examples" / "sample_logs.txt"


def line(time, user, ip="203.0.113.5"):
    return f"2026-12-20T{time}+0100 h sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


def test_sample_log_shows_the_three_patterns(capsys):
    assert main(["logs", str(SAMPLE)]) == 0
    output = capsys.readouterr().out
    for text in ("Repeated failed logins", "password spraying", "Successful login after"):
        assert text in output
    assert "alice" not in output  # one mistake, then success: not suspicious


def test_few_or_slow_failures_are_not_reported():
    few = [line(f"09:00:0{i}", "root") for i in range(4)]
    slow = [line(f"{hour:02d}:00:00", "root") for hour in range(8)]
    for lines in (few, slow):
        assert detect(parse_lines(lines)[0]) == []


def test_user_name_cannot_fake_the_source_address():
    events, _ = parse_lines([line("09:00:00", "invalid user x from 10.0.0.1 port 1 ssh2")])
    assert events[0].ip == "203.0.113.5"


def test_old_timestamps_repeats_and_damaged_lines():
    lines = [
        "Dec  2 09:00:00 h sshd[1]: message repeated 5 times: "
        "[ Failed password for root from 203.0.113.5 port 22 ssh2]",
        "garbage \x00\x1b",
        "Feb 30 09:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2",
    ]
    events, total = parse_lines(lines)
    assert (len(events), total) == (5, 3)


def test_missing_log_file_is_a_clean_error(capsys):
    assert main(["logs", "no-such-file"]) == 1
    assert "could not read" in capsys.readouterr().err
