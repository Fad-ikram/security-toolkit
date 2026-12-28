import pytest

from security_toolkit.cli import main


@pytest.mark.parametrize("url", ["http://a b/", "http://a..b/", "http://example.com:99999/"])
def test_odd_urls_give_a_message(url, capsys):
    assert main(["web", url]) == 1
    assert capsys.readouterr().err.startswith("Error:")


@pytest.mark.parametrize("value", ["0", "-3", "abc", "99999999999999"])
def test_bad_numbers_are_rejected(value):
    with pytest.raises(SystemExit) as exit_info:
        main(["logs", "x.log", "--window", value])
    assert exit_info.value.code == 2


@pytest.mark.parametrize("content", [b"", b"\xff\xfe\x00 \x1b[31m\n", b"x" * 100_000])
def test_empty_or_binary_logs(tmp_path, content, capsys):
    path = tmp_path / "odd.log"
    path.write_bytes(content)
    assert main(["logs", str(path)]) == 0
    assert "found 0 login events" in capsys.readouterr().out


def test_impossible_dates(tmp_path):
    line = "0001-01-01T00:00:00 h sshd[1]: {} password for root from 192.0.2.1 port 1 ssh2\n"
    path = tmp_path / "old.log"
    path.write_text(line.format("Failed") * 5 + line.format("Accepted"))
    assert main(["logs", str(path)]) == 0


def test_ctrl_c(monkeypatch):
    def interrupt(path):
        raise KeyboardInterrupt

    monkeypatch.setattr("security_toolkit.cli.parse_file", interrupt)
    assert main(["logs", "x.log"]) == 130
