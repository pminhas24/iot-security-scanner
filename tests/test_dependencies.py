"""What is installed is what is used, and nothing dead is left (#56)."""

import re
import sys
from pathlib import Path

import pytest

import cli

ROOT = Path(__file__).resolve().parent.parent


def pinned(name: str) -> set[str]:
    lines = (ROOT / name).read_text("utf-8").splitlines()
    return {line.split("==")[0].lower() for line in lines if "==" in line}


def test_the_program_does_not_install_test_tools_or_unused_packages():
    assert not pinned("requirements.txt") & {
        "pytest", "flake8", "beautifulsoup4", "soupsieve", "psycopg2-binary"}
    assert pinned("requirements-dev.txt") == {"pytest", "flake8"}
    assert "-r requirements.txt" in (ROOT / "requirements-dev.txt").read_text("utf-8")


def test_everything_imported_is_required():
    imported = set()
    for file in (ROOT / "src").rglob("*.py"):
        imported |= set(re.findall(r"^\s*(?:from|import) (\w+)", file.read_text("utf-8"),
                                   re.MULTILINE))
    own = {p.stem for p in (ROOT / "src").iterdir()}
    names = {"flask", "werkzeug", "requests", "paramiko", "urllib3"}
    third_party = imported & names
    assert third_party <= pinned("requirements.txt")
    known = set(sys.stdlib_module_names) | own | names
    # Words that start a line of a docstring are no imports.
    assert not {"bs4", "psycopg2", "nmap", "scapy"} & (imported - known)


@pytest.mark.parametrize("flag", ["--db-type", "--db-host", "--db-password"])
def test_the_postgresql_options_are_gone(monkeypatch, capsys, flag):
    monkeypatch.setattr(sys, "argv", ["iot-scanner", flag, "x"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_ci_installs_the_test_tools():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8")
    assert "pip install -r requirements-dev.txt" in ci
