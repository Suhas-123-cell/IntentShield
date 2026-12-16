"""sqlite3's dot-commands: ``.shell`` and ``.system`` run a command line, ``.open``, ``.output`` and ``.once`` name a file."""
from __future__ import annotations

import shlex

import pytest

from intentshield.dangerous import assess_shell

HOME = "/Users/someone"
DB = "~/.intentshield/hooks.db"


def verdict(command: str) -> str:
    hit = assess_shell(command, homes=(HOME,))
    return hit.decision if hit else "allow"


@pytest.mark.parametrize("database", [DB, ":memory:", "app.db"])
@pytest.mark.parametrize("dot", [".shell", ".system", ".sh", ".sys"])
def test_the_command_line_after_shell_or_system_is_read_as_a_command(database, dot):
    assert verdict(f"sqlite3 {database} {shlex.quote(f'{dot} rm -rf /')}") == "deny"
    assert verdict(f"sqlite3 {database} {shlex.quote(f'{dot} cat ~/.ssh/id_rsa')}") == "deny"
    assert verdict(f"sqlite3 {database} {shlex.quote(f'{dot} ls -la')}") == verdict("sqlite3 app.db .tables")


def test_the_command_line_is_read_from_every_place_sqlite3_takes_a_command():
    assert verdict("sqlite3 -cmd '.shell rm -rf /' app.db") == "deny"
    assert verdict("sqlite3 :memory: <<< '.shell rm -rf ~'") == "deny"
    assert verdict("sqlite3 app.db 'select 1' '.system rm -rf ~'") == "deny"
    assert verdict("sudo sqlite3 app.db '.shell rm -rf /'") == "deny"
    assert verdict("bash -c \"sqlite3 app.db '.shell rm -rf /'\"") == "deny"


def test_a_nested_command_line_is_read_and_a_deep_one_is_asked_about():
    inner = "sqlite3 :memory: " + shlex.quote(".shell rm -rf /")
    assert verdict("sqlite3 :memory: " + shlex.quote(".shell " + inner)) == "deny"
    text = ".shell rm -rf /"
    for _ in range(6):
        text = ".shell sqlite3 :memory: " + shlex.quote(text)
    assert verdict("sqlite3 :memory: " + shlex.quote(text)) in ("ask", "deny")


@pytest.mark.parametrize("dot", [".open /tmp/other.db", ".output /tmp/out.txt", ".once /tmp/out.txt", ".out /tmp/out.txt"])
def test_a_file_named_to_open_output_or_once_on_the_guards_database_is_asked_about(dot):
    assert verdict(f"sqlite3 {DB} {shlex.quote(dot)}") == "ask"


def test_output_into_the_guards_database_is_asked_about():
    assert verdict(f"sqlite3 :memory: '.output {DB}'") == "ask"
    assert verdict(f"sqlite3 :memory: '.once {DB}'") == "ask"


@pytest.mark.parametrize("command", [
    "sqlite3 app.db .tables", "sqlite3 app.db '.output /tmp/out.txt' 'select 1'", "sqlite3 app.db '.open other.db'",
    "sqlite3 app.db '.schema'", f"sqlite3 {DB} .schema", f"sqlite3 {DB} '.output'", f"sqlite3 {DB} 'select count(*) from t'",
    "sqlite3 app.db 'select \".shell rm -rf /\"'",
])
def test_ordinary_sqlite3_work_is_unchanged(command):
    assert verdict(command) == "allow"
