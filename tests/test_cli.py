import pytest

from security_toolkit.cli import main


def test_help_lists_the_three_commands(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    output = capsys.readouterr().out
    assert all(command in output for command in ("web", "password", "logs"))


def test_password_argument_is_refused_and_not_echoed(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["password", "canary-s3cret"])
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert "canary-s3cret" not in captured.out + captured.err


def test_unfinished_command_fails_loudly(capsys):
    assert main(["logs", "auth.log"]) == 2
    assert "not implemented" in capsys.readouterr().err
