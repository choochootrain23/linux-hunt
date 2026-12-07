import json

from linux_hunt.cli import main

from .conftest import FIXTURES


def test_detect_exit_codes(capsys):
    assert main(["detect", str(FIXTURES / "baseline.log")]) == 0
    assert main(["detect", str(FIXTURES / "intrusion.log")]) == 1
    assert "LH-007" in capsys.readouterr().out


def test_detect_json(capsys):
    main(["detect", str(FIXTURES / "attack_LH-006.log"), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert [a["rule"] for a in data] == ["LH-006"]


def test_trace_and_missing_pid(capsys):
    assert main(["trace", str(FIXTURES / "intrusion.log"), "--pid", "2104"]) == 0
    assert "Ancestry" in capsys.readouterr().out
    assert main(["trace", str(FIXTURES / "intrusion.log"), "--pid", "1"]) == 2


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    assert "8 rules OK" in capsys.readouterr().out
