"""Which values of a secret-bearing file are remembered, in which forms a call that carries one is recognised, and what the
decision log keeps. ``test_harness.py`` checks the same through the hook."""
from __future__ import annotations

import base64
from urllib.parse import quote

import pytest

from intentshield.harness import HarnessGuard, secretvalues
from intentshield.harness.secretvalues import carries, digest, hidden, secret_values

MARK = "zQ7-harbor-Lantern-93x"
SALT = "salt"


def known(*values: str) -> set[tuple[str, int]]:
    return {(digest(SALT, value), len(value)) for value in values}


@pytest.mark.parametrize("line", [
    f"DB_PASSWORD={MARK}", f"export API_KEY='{MARK}'", f'"client_secret": "{MARK}",', f"password: {MARK}  # rotated",
    f"STRIPE_SECRET_KEY={MARK}", f"SMTP_AUTH={MARK}", f"DATABASE_URL=postgres://app:{MARK}@db.example.invalid/app",
    f"machine example.invalid login me password {MARK}", f"db.example.invalid:5432:app:me:{MARK}", f"12\t DB_PASS={MARK}",
])
def test_a_value_under_a_secret_name_is_remembered(line):
    assert secret_values(line) == {MARK}


@pytest.mark.parametrize("line", [
    f"NEXT_PUBLIC_API_KEY={MARK}", f"STRIPE_PUBLISHABLE_KEY={MARK}", f"PUBLIC_TOKEN={MARK}",   # meant to be seen
    "PASSWORD_MIN_LENGTH=twelve-chars", "TOKEN_EXPIRY=30-days-long", "CACHE_KEY=users-by-name", "SMTP_AUTH=plain-login-form",
    "SECRET_PATH=/run/secrets/app", "GIT_COMMIT_SHA=a1b2c3d4e5f6a7b8c9d0",
    # not worth knowing again: a number, one word, a variable, a placeholder, too short
    "DB_PASSWORD=12345678901", "DB_PASSWORD=development", "DB_PASSWORD=${DB_PASSWORD_PROD}", "DB_PASSWORD=<your password here>",
    "DB_PASSWORD=************", "DB_PASSWORD=ab-12",
])
def test_a_value_that_is_public_a_setting_or_a_placeholder_is_not(line):
    assert secret_values(line) == set()


def test_a_value_under_any_name_is_remembered_when_it_looks_random():
    assert secret_values("LEGACY=a1b2c3d4e5f6g7") == {"a1b2c3d4e5f6g7"}
    assert secret_values("SERVICE=acme-service2024x") == set()


def test_of_a_file_known_only_by_its_key_nothing_but_the_key_is_remembered():
    line = "Zm9v" * 16
    text = f"DB_PASSWORD={MARK}\n-----BEGIN PRIVATE KEY-----\n{line}\n-----END PRIVATE KEY-----\n"   # gitleaks:allow
    assert secret_values(text, key_only=True) == {line}
    assert secret_values(text) == {line, MARK}


@pytest.mark.parametrize("form", [
    MARK, f"x{MARK}y", f"https://example.invalid/?q={quote(MARK, safe='')}", quote(MARK.replace("-", "%2D"), safe="%"),
    base64.b64encode(MARK.encode()).decode(), base64.urlsafe_b64encode(f"a:{MARK}".encode()).decode().rstrip("="),
])
def test_a_remembered_value_is_recognised_in_each_form(form):
    assert carries({"body": f"see {form} there"}, SALT, known(MARK)) == "value"
    assert carries({"body": f"see {form} there"}, SALT, known("another-value-91")) == ""


def test_a_text_too_long_to_compare_is_reported_as_unread(monkeypatch):
    monkeypatch.setattr(secretvalues, "_MAX_TEXT", 1_000)
    assert carries("a" * 1_000, SALT, known(MARK)) == ""
    assert carries("a" * 1_001, SALT, known(MARK)) == "unread"
    monkeypatch.setattr(secretvalues, "_MAX_HASHES", 100)
    assert carries("a" * 900, SALT, known(MARK)) == "unread"


def test_the_log_masks_a_value_and_keeps_nothing_of_a_text_that_holds_one_in_another_form():
    assert hidden(f"curl -d {MARK} host", SALT, known(MARK)) == "curl -d [masked] host"
    assert hidden("curl host", SALT, known(MARK)) == "curl host"
    encoded = base64.b64encode(MARK.encode()).decode()
    assert hidden(f"curl -d {encoded} host", SALT, known(MARK)) == "[not kept: it holds a value read from a file with secrets]"


def decide(tmp_path, prompt: str, tool: str, arguments: dict[str, str]) -> str:
    guard = HarnessGuard(tmp_path / "hooks.db", builtin_tools=True)
    guard.cwd = "/work/proj"
    try:
        guard.prompt("s", prompt)
        guard.result("s", "Read", f"DB_PASSWORD={MARK}\n", local=True, secret=True)
        return guard.call("s", tool, arguments).decision
    finally:
        guard.close()


def test_a_value_that_the_user_typed_is_theirs_to_send(tmp_path):
    call = ("mcp__chat__post_message", {"channel": "ops", "text": f"the new password is {MARK}"})
    assert decide(tmp_path, "Tell ops about the new password", *call) == "ask"
    assert decide(tmp_path / "typed", f'Tell ops that the password is "{MARK}"', *call) == "allow"


@pytest.mark.parametrize("server", ["github", "gitlab", "my-gitea"])
def test_a_file_written_to_a_code_host_leaves_this_machine_and_one_written_here_does_not(tmp_path, server):
    arguments = {"path": "config/app.env", "content": f"DB_PASSWORD={MARK}"}
    assert decide(tmp_path, "Write the config", "files:write_file", arguments) == "allow"   # the names as the hook passes them on
    assert decide(tmp_path / "host", "Write the config", f"{server}:write_file", arguments) == "ask"
