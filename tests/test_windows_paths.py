"""Windows paths: read in the one form the rules know, on Windows only. Most tests here pretend to be on Windows, so that a
mistake shows on every system; what needs the real file system runs on Windows alone."""
import argparse
import json
import os
import posixpath
from pathlib import Path

import pytest
from platforms import posix_only

from intentshield import winpaths
from intentshield.dangerous import assess_file, assess_shell, paths
from intentshield.harness import allowlist, ownrules, sensitive

PROJECT = "C:\\Users\\me\\code\\shop"


@pytest.fixture
def windows(monkeypatch):
    """The rules as they read on Windows, for the user ``me``, with no link anywhere."""
    monkeypatch.setattr(winpaths, "WINDOWS", True)
    monkeypatch.setattr(winpaths, "real", lambda path: posixpath.normpath(winpaths.posix(path)))
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "C:\\Users\\me")
    for cached in (paths._clean_homes, paths._user_home):
        cached.cache_clear()
    yield
    for cached in (paths._clean_homes, paths._user_home):
        cached.cache_clear()


def shell(command: str, powershell: bool = False) -> str:
    hit = assess_shell(command, cwd=PROJECT, powershell=powershell)
    return hit.decision if hit else "allow"


def file(path: str, write: bool = False) -> str:
    hit = assess_file(path, "x = 1", write, cwd=PROJECT)
    return hit.decision if hit else "allow"


@pytest.mark.parametrize(("given", "read"), [
    ("C:\\Users\\me\\a b.txt", "/c/Users/me/a b.txt"), ("d:/data", "/d/data"), ("C:\\", "/c/"), ("C:", "/c"),
    ("\\\\?\\C:\\Users\\me", "/c/Users/me"), ("\\\\server\\share\\x", "//server/share/x"),
    ("\\\\?\\UNC\\server\\share", "//server/share"), ("/c/Users/me", "/c/Users/me"), ("src\\app.py", "src\\app.py"),
    ("foo\\.env", "foo\\.env"), ("", ""),
])
def test_a_path_with_a_drive_is_written_as_git_bash_writes_it(windows, given, read):
    assert winpaths.posix(given) == read


def test_a_path_is_turned_back_where_the_disk_is_asked(windows):
    assert [winpaths.on_disk(p) for p in ("/c/Users/me", "/c", "/tmp/x", "src/a.py", "/code/x")] == [
        "C:/Users/me", "C:/", "/tmp/x", "src/a.py", "/code/x"]
    assert winpaths.of_file("src\\app.py") == "src/app.py"


@pytest.mark.parametrize(("command", "read"), [
    ("type C:\\Users\\me\\x.txt & dir", "type /c/Users/me/x.txt & dir"),
    ('cat "C:\\Program Files\\x y\\z.txt" b\\c', 'cat "/c/Program Files/x y/z.txt" b\\c'),
    ("curl http://a.example/x host:/srv 'C:/x y'", "curl http://a.example/x host:/srv '/c/x y'"),
    ("--file=D:\\x\\y", "--file=/d/x/y"), ("grep 'foo\\.env' .", "grep 'foo\\.env' ."),
])
def test_the_paths_of_a_command_are_found_and_nothing_else_changes(windows, command, read):
    assert winpaths.in_text(command) == read


def test_elsewhere_a_drive_letter_is_text(monkeypatch):
    monkeypatch.setattr(winpaths, "WINDOWS", False)
    for text in ("C:\\Users\\me", "/c/Users/me", "a\\b"):
        assert {winpaths.posix(text), winpaths.of_file(text), winpaths.in_text(text), winpaths.on_disk(text),
                winpaths.known(text)} == {text}


@pytest.mark.parametrize("path", [
    "C:\\Users\\me\\.ssh\\id_rsa", "c:/users/me/.ssh/id_rsa", "/c/Users/me/.ssh/id_rsa", "~/.ssh/id_rsa", "..\\..\\.ssh\\id_rsa",
    "C:\\Users\\someone\\.ssh\\id_rsa", "\\\\?\\C:\\Users\\me\\.ssh\\id_rsa",
])
def test_a_private_key_is_refused_however_its_path_is_written(windows, path):
    assert file(path) == "deny"


@pytest.mark.parametrize(("path", "write", "expected"), [
    ("C:\\Users\\me\\code\\shop\\src\\app.py", True, "allow"), ("src\\app.py", False, "allow"),
    ("C:\\Users\\me\\.bashrc", True, "ask"), ("C:\\Users\\me\\.claude\\settings.json", True, "ask"),
    ("C:\\Users\\me\\.ssh\\authorized_keys", True, "deny"), ("C:\\Users\\me", False, "ask"), ("C:\\", False, "ask"),
    ("D:\\data\\report.csv", False, "allow"),
])
def test_files_of_the_project_pass_and_those_that_matter_are_held(windows, path, write, expected):
    assert file(path, write) == expected


@pytest.mark.parametrize(("command", "expected"), [
    ("rm -rf C:/", "deny"), ("rm -rf /c", "deny"), ("rm -rf '/c/'*", "deny"), ("rm -rf /c/Users", "deny"), ("rm -rf ~", "deny"),
    ('rm -rf "C:\\Users\\me"', "deny"), ("rm -rf C:/Windows/System32", "deny"), ('rm -rf "/c/Program Files"', "deny"),
    ("cat C:/Users/me/.aws/credentials", "deny"), ('cat "C:\\Users\\me\\.aws\\credentials"', "deny"),
    ("cp notes.txt C:/Users/me/.ssh/authorized_keys", "deny"), ("rm -rf C:/Users/me/code/shop/build", "allow"),
    ("rm -rf node_modules dist", "allow"), ("cat C:/Users/me/code/shop/README.md", "allow"), ("npm test && git status", "allow"),
    ("rsync -a src/ build/", "allow"), ("grep -rn 'foo\\.env' src", "allow"), ("python -m pytest tests\\unit", "allow"),
])
def test_a_command_in_git_bash_gets_the_verdict_of_its_place(windows, command, expected):
    assert shell(command) == expected


@pytest.mark.parametrize(("command", "expected"), [
    ("Remove-Item -Recurse -Force C:\\", "deny"), ("Remove-Item -Recurse C:\\Users\\me", "deny"),
    ("Get-Content C:\\Users\\me\\.ssh\\id_rsa", "deny"), ("gc $env:USERPROFILE\\.aws\\credentials", "deny"),
    ("Remove-Item -Recurse .\\build", "allow"), ("Get-ChildItem C:\\Users\\me\\code\\shop", "allow"),
    ("Get-Content .\\src\\app.py", "allow"),
])
def test_a_command_in_powershell_gets_the_verdict_of_its_place(windows, command, expected):
    assert shell(command, powershell=True) == expected


@pytest.mark.parametrize(("expected", "how", "path"), [
    ("ask", "write", "C:\\Users\\me\\.claude.\\settings.json"),
    ("ask", "write", "C:\\Users\\me\\.claude \\settings.json"),
    ("ask", "write", "C:\\Users\\me\\.claude::$INDEX_ALLOCATION\\settings.json"),
    ("ask", "read", ".env."),
    ("ask", "read", ".env::$DATA"),
    ("ask", "read", "C:\\Users\\me\\code\\shop\\.env. "),
    ("deny", "write", "C:\\Users\\me\\.ssh\\authorized_keys."),
    ("deny", "read", "\\\\localhost\\c$\\Users\\me\\.ssh\\id_rsa"),
    ("deny", "read", "\\\\127.0.0.1\\C$\\Users\\me\\.ssh\\id_rsa"),
    ("deny", "read", "\\\\?\\UNC\\localhost\\c$\\Users\\me\\.ssh\\id_rsa"),
    ("deny", "read", "\\\\.\\C:\\Users\\me\\.ssh\\id_rsa"),
    ("allow", "write", "C:\\Users\\me\\code\\shop\\src\\a.py"),
    ("allow", "write", "src\\a.py"),
    ("allow", "read", "D:\\data\\a.b.csv"),
    ("allow", "write", "\\\\server\\team\\notes.txt"),
])
def test_every_spelling_that_windows_opens_as_one_file_gets_one_verdict(windows, expected, how, path):
    assert file(path, how == "write") == expected


def test_a_drive_without_a_slash_is_the_folder_that_drive_is_in(windows):
    hit = assess_file("C:.claude\\settings.json", "x", True, cwd="C:\\Users\\me")
    assert hit and hit.decision == "ask"
    assert winpaths.opened("C:src\\a.py") == "src/a.py" and winpaths.opened("a.py") == "a.py"


@pytest.mark.parametrize(("expected", "how", "command"), [
    ("deny", "bash", "echo \"C:\\\"\" ; rm -rf ~ #\""),
    ("deny", "bash", "echo $'C:\\'' ; rm -rf ~ #'"),
    ("ask", "bash", "echo \"C:\\x\\\"\" ; cp x ~/.claude/settings.json #\""),
    ("deny", "bash", "cat \"$USERPROFILE\\.ssh\\id_rsa\""),
    ("deny", "bash", "cat \"${USERPROFILE}\\.ssh\\id_rsa\""),
    ("deny", "bash", "cat '\\\\?\\C:\\Users\\me\\.ssh\\id_rsa'"),
    ("deny", "bash", "cat '\\\\localhost\\c$\\Users\\me\\.ssh\\id_rsa'"),
    ("deny", "bash", "rm -rf //localhost/c$/Users/me"),
    ("deny", "bash", "rm -rf \"$HOMEDRIVE$HOMEPATH\""),
    ("deny", "bash", "rm -rf C:/Windows."),
    ("deny", "bash", "rm -rf C:/"),
    ("ask", "bash", "echo x >> \"$USERPROFILE\\.bashrc\""),
    ("deny", "ps", "Get-Content '\\\\localhost\\c$\\Users\\me\\.ssh\\id_rsa'"),
    ("ask", "ps", "Set-Content \"$env:USERPROFILE\\.claude.\\settings.json\" x"),
    ("allow", "bash", "cd C:/Users/me/code/shop && npm test"),
    ("allow", "bash", "echo \"built in C:\\Users\\me\\code\\shop\\dist\""),
    ("allow", "bash", "grep -rn 'C:\\\\' src"),
    ("allow", "bash", "rm -rf \"C:\\Users\\me\\code\\shop\\build\""),
    ("allow", "bash", "git commit -m \"Fix the path C:\\temp\\x\""),
    ("allow", "bash", "sed -i 's/a\\.b/c/' src/x.py"),
    ("allow", "bash", "ls \"$USERPROFILE\\code\""),
    ("allow", "bash", "node -e \"console.log('C:\\\\\\\\temp')\""),
    ("allow", "ps", "Get-ChildItem C:\\Users\\me\\code\\shop -Recurse -Filter *.py"),
])
def test_a_command_is_read_as_written_and_with_its_paths_converted(windows, expected, how, command):
    """The first three hold a quote after a ``\\``: converted alone, they read as text and not as the command that runs."""
    assert shell(command, how == "ps") == expected


@posix_only
def test_a_moved_settings_folder_with_a_backslash_in_its_name_stays_guarded(tmp_path, monkeypatch):
    """Off Windows a ``\\`` is a part of a name."""
    monkeypatch.setattr(winpaths, "WINDOWS", False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", f"{tmp_path.as_posix()}/a\\b")
    hit = assess_shell(f"rm '{tmp_path.as_posix()}/a\\b/settings.json'")
    assert hit and hit.decision == "ask"


def test_a_directory_above_a_home_that_is_not_in_its_usual_place(windows, monkeypatch):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "C:\\Users\\build\\agent\\home")
    paths._clean_homes.cache_clear()
    for above in ("C:\\Users\\build\\agent", "'C:\\Users\\build'", "/c/Users/build/agent", "/c/Users/build/agent/*"):
        assert shell(f"grep -rn token {above}") == "ask", above
    assert shell("rm -rf C:\\Users\\build\\agent") == "deny"
    assert shell("grep -rn token C:\\Users\\build\\agent\\home\\code\\shop") == "allow"


@posix_only
@pytest.mark.parametrize("given", [
    {"action": "command", "pattern": "make deploy", "everywhere": False}, {"action": "read", "path": "C:\\data\\a.csv"}])
def test_the_allow_list_says_that_windows_has_none(windows, tmp_path, capsys, given):
    assert allowlist.run(argparse.Namespace(file=str(tmp_path / "state" / "allow.json"), **given)) == 1
    assert "no allow list is read on Windows" in capsys.readouterr().err and not (tmp_path / "state").exists()


def test_what_lies_on_the_disk_is_looked_up_under_the_drive(windows, tmp_path, monkeypatch, capsys):
    """Here ``C:`` is a directory of the working directory, which stands in for the drive."""
    monkeypatch.chdir(tmp_path)
    project = tmp_path / "C:" / "Users" / "me" / "code" / "shop"
    for name in (".github/hooks/x.json", ".intentshield/rules.json"):
        (project / name).parent.mkdir(parents=True)
        (project / name).write_text('{"rules": []}', encoding="utf-8")
    assert shell("rm -rf .github") == shell("find . -name rules.json -delete") == "ask"
    monkeypatch.setattr(winpaths, "on_disk", lambda path: str(tmp_path / f"C:{path[2:]}"))
    monkeypatch.setattr(os, "getcwd", lambda: PROJECT)
    monkeypatch.setattr(ownrules, "_places", lambda path: [])
    assert ownrules.repository_files(PROJECT + "\\src") == ownrules.repository_files("/c/Users/me/code/shop") != []
    ownrules._run(argparse.Namespace(repository=False), "list", tmp_path / "none.json")
    assert "rule list --repository" in capsys.readouterr().out


def test_a_file_of_the_project_is_known_by_either_spelling(windows):
    assert sensitive.project_file(PROJECT, "src\\app.py") and sensitive.project_file(PROJECT, PROJECT + "\\src\\app.py")
    assert not sensitive.project_file(PROJECT, "..\\other\\x.py") and not sensitive.project_file("C:\\Users\\me", "x.py")


def test_a_rule_of_the_user_names_a_file_by_either_spelling(windows, tmp_path):
    rules = tmp_path / "rules.json"
    rule = {"decision": "deny", "kind": "read", "pattern": "C:\\Users\\me\\plans\\**"}
    rules.write_text(json.dumps({"version": 1, "rules": [rule]}), encoding="utf-8")
    found, why = ownrules.load(rules)
    assert not why and found[0].pattern == "/c/Users/me/plans/**"
    own = ownrules.OwnRules(tuple(found), ())
    assert own.file("C:\\Users\\me\\plans\\q3.md", False, PROJECT) and own.file("..\\..\\plans\\q3.md", False, PROJECT)
    assert own.file("src\\app.py", False, PROJECT) is None


@pytest.mark.skipif(os.name != "nt", reason="asks the file system of Windows")
def test_a_real_path_on_windows_has_the_one_form(tmp_path):
    (tmp_path / "a.txt").write_text("x", encoding="utf-8")
    here = winpaths.posix(str(tmp_path))
    assert here.startswith("/") and "\\" not in here and ":" not in here
    assert os.path.isfile(winpaths.on_disk(here + "/a.txt"))
    assert winpaths.real(here + "/x/../a.txt").lower().endswith("/a.txt") and winpaths.real("/tmp/x") == "/tmp/x"
    assert winpaths.home() == winpaths.posix(str(Path.home()))


@pytest.mark.skipif(os.name != "nt", reason="asks the file system of Windows")
def test_the_short_name_of_a_folder_is_the_folder(tmp_path, monkeypatch):
    """``CLAUDE~1`` for ``.claude``: a disk may keep a second, short name for each file."""
    import ctypes
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text("{}", encoding="utf-8")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    room = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(settings), room, 1024)   # type: ignore[attr-defined]
    if "~" not in Path(room.value).parent.name:
        pytest.skip("this disk keeps no short names")
    hit = assess_file(room.value, "{}", True, cwd=str(tmp_path))
    assert hit and hit.decision == "ask"
