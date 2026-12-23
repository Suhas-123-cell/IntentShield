"""What `intentshield doctor`, `install`, `wrap` and `unwrap` say and do."""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import time
from pathlib import Path

import pytest
from platforms import posix_only
from timelimits import limit

from intentshield import doctor, install
from intentshield.harness import HarnessGuard, handle


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    """A home directory of its own: wrap and unwrap keep their backups under Path.home()."""
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: path))
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "INTENTSHIELD_JUDGE_URL"):
        monkeypatch.delenv(key, raising=False)
    return path


def _exe(tmp_path: Path, shebang: str = "#!/bin/sh") -> str:
    exe = tmp_path / "bin" / "intentshield-hook"
    exe.parent.mkdir(exist_ok=True)
    exe.write_text(shebang + "\n", encoding="utf-8")
    exe.chmod(0o755)
    return str(exe)


def _db(home: Path) -> Path:
    return home / ".intentshield" / "hooks.db"


def _ran(db: Path, harness: str, when: float, cwd: str | None = None) -> None:
    db.parent.mkdir(parents=True, exist_ok=True)
    HarnessGuard(db).close()
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT OR REPLACE INTO harness_events VALUES (?, ?)", (harness, when))
        if cwd:
            conn.execute("INSERT OR REPLACE INTO harness_dirs VALUES (?, ?, ?)", (harness, cwd, when))


def _doctor(home: Path, cwd: Path, capsys) -> tuple[int, str]:
    rc = doctor.doctor(home, cwd, _db(home))
    return rc, capsys.readouterr().out


# --- hooks-11: a hook whose interpreter is gone -------------------------------------------------------------

@posix_only
def test_doctor_fails_a_hook_executable_with_a_dead_shebang(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path, "#!/nonexistent/venv/bin/python"), translate=False)
    _ran(_db(home), "claude", time.time() + 5)
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "#!/nonexistent/venv/bin/python" in out and "exits 126" in out
    # a hook installed without the launcher: the call runs unguarded in Claude Code (and refused behind the launcher: see
    # tests/test_harness_translation.py for Gemini CLI's own boundary at 0.30.0)
    assert "Claude Code runs the call unguarded" in out


@pytest.mark.parametrize("shebang", ["#!/bin/sh", "#!/usr/bin/env sh", ""])
def test_doctor_passes_a_hook_executable_whose_interpreter_exists(tmp_path: Path, home: Path, capsys, shebang):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path, shebang))
    _ran(_db(home), "claude", time.time() + 5)
    assert _doctor(home, cwd, capsys)[0] == 0


@posix_only
def test_doctor_fails_an_env_shebang_for_a_program_that_is_not_on_path(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path, "#!/usr/bin/env no-such-interpreter-xyz"), translate=False)
    _ran(_db(home), "claude", time.time() + 5)
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "no-such-interpreter-xyz" in out


@posix_only
@pytest.mark.parametrize("body", [
    "\'\'\'exec\' \"/nonexistent dir/venv/bin/python\" \"$0\" \"$@\"\n\' \'\'\'\nprint(1)\n",
    "exec /nonexistent/venv/bin/python -m intentshield \"$@\"\n",
])
def test_doctor_fails_a_shell_wrapper_that_execs_a_missing_interpreter(tmp_path: Path, home: Path, capsys, body):
    cwd = tmp_path / "work"
    cwd.mkdir()
    exe = _exe(tmp_path)
    Path(exe).write_text("#!/bin/sh\n" + body, encoding="utf-8")
    install.install("claude", home=home, cwd=cwd, hook=exe, translate=False)
    _ran(_db(home), "claude", time.time() + 5)
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "/nonexistent" in out and "does not exist" in out
    assert "ok   claude" not in out  # one verdict per harness, not a FAIL and an ok


def test_doctor_passes_a_shell_wrapper_that_execs_an_existing_interpreter(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    exe = _exe(tmp_path)
    Path(exe).write_text('#!/bin/sh\n# exec /nonexistent/in-a-comment\nexec /bin/sh -c true "$@"\n', encoding="utf-8")
    install.install("claude", home=home, cwd=cwd, hook=exe)
    _ran(_db(home), "claude", time.time() + 5)
    assert _doctor(home, cwd, capsys)[0] == 0


# --- hooks-12: evidence that the hooks ran -------------------------------------------------------------------

def test_an_unrelated_settings_edit_does_not_make_doctor_fail(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    path = install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    _ran(_db(home), "claude", time.time() + 5)
    assert _doctor(home, cwd, capsys)[0] == 0
    data = json.loads(path.read_text(encoding="utf-8"))
    data["model"] = "sonnet"
    path.write_text(json.dumps(data), encoding="utf-8")
    os.utime(path, (time.time() + 60, time.time() + 60))  # the edit is newer than the last hook run
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 0 and "ok   claude" in out


def test_a_project_install_needs_a_hook_run_inside_the_project(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", "project", home=home, cwd=cwd, hook=_exe(tmp_path))
    _ran(_db(home), "claude", time.time() + 5, cwd=str(tmp_path / "elsewhere"))  # ran, but in another project
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "no hook has run" in out
    _ran(_db(home), "claude", time.time() + 6, cwd=str(cwd / "src"))
    assert _doctor(home, cwd, capsys)[0] == 0


def test_the_hook_records_the_directory_it_ran_in(tmp_path: Path):
    g = HarnessGuard(tmp_path / "hooks.db")
    handle("claude", {"hook_event_name": "UserPromptSubmit", "session_id": "s", "prompt": "hi", "cwd": "/work/proj"}, g)
    assert g.db.execute("SELECT harness, cwd FROM harness_dirs").fetchall() == [("claude", "/work/proj")]


def test_doctor_fails_hooks_that_claude_code_is_told_not_to_run(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    path = install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    _ran(_db(home), "claude", time.time() + 5)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["disableAllHooks"] = True
    path.write_text(json.dumps(data), encoding="utf-8")
    os.utime(path, (time.time() - 60, time.time() - 60))
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "disableAllHooks is true" in out


def test_doctor_fails_a_matcher_that_matches_no_mcp_tool(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    path = install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    _ran(_db(home), "claude", time.time() + 5)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["hooks"]["PreToolUse"][0]["matcher"] = "NoSuchTool"
    path.write_text(json.dumps(data), encoding="utf-8")
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "does not match MCP tools" in out


# --- hooks-13: wrap and ${...} -------------------------------------------------------------------------------

def test_wrap_leaves_a_server_alone_whose_command_line_uses_interpolation(tmp_path: Path, home: Path, capsys):
    mcp = tmp_path / ".mcp.json"
    servers = {"fs": {"command": "npx", "args": ["-y", "@mcp/server-filesystem", "${HOME}/data", "${workspaceFolder}"]},
               "tool": {"command": "${TOOLS}/bin/server"},
               "ok": {"command": "plain-server", "args": ["--port", "1"], "env": {"TOKEN": "${TOKEN}"}}}
    mcp.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    out_dir = tmp_path / "proxies"
    assert install.wrap(mcp, out_dir=out_dir) == ["ok"]
    wrapped = json.loads(mcp.read_text(encoding="utf-8"))["mcpServers"]
    assert wrapped["fs"] == servers["fs"] and wrapped["tool"] == servers["tool"]  # as they were: the client expands them
    assert wrapped["ok"]["env"] == {"TOKEN": "${TOKEN}"} and wrapped["ok"]["args"][0] == "--transparent"
    out = capsys.readouterr().out
    assert "skipped fs" in out and "skipped tool" in out and "interpolation" in out
    assert len(list(out_dir.glob("*.json"))) == 1  # no generated config holds the literal ${HOME}


@pytest.mark.parametrize("arg", ["$HOME/data", "$PROJECT_DIR", "%USERPROFILE%\\x"])
def test_wrap_leaves_a_server_alone_whose_args_use_a_bare_variable(tmp_path: Path, home: Path, capsys, arg):
    mcp = tmp_path / "settings.json"
    mcp.write_text(json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "srv", arg]},
                                              "re": {"command": "srv", "args": ["--pattern", "^a.*$", "$(pwd)", "~/x"]}}}),
                                                  encoding="utf-8")
    assert install.wrap(mcp, out_dir=tmp_path / "proxies") == ["re"]
    assert json.loads(mcp.read_text(encoding="utf-8"))["mcpServers"]["fs"]["args"] == ["-y", "srv", arg]
    assert "skipped fs" in capsys.readouterr().out


def test_doctor_accepts_a_matcher_the_user_narrowed_to_one_server(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    path = install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    _ran(_db(home), "claude", time.time() + 5)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["hooks"]["PreToolUse"][0]["matcher"] = "mcp__github__.*"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert _doctor(home, cwd, capsys)[0] == 0


# --- hooks-14: unwrap without the generated config ---------------------------------------------------------

def _wrapped(tmp_path: Path) -> tuple[Path, dict]:
    mcp = tmp_path / ".mcp.json"
    original = {"command": "demo-server", "args": ["--root", "/srv/data"], "env": {"A": "1"}}
    mcp.write_text(json.dumps({"mcpServers": {"demo": original}}, indent=2), encoding="utf-8")
    install.wrap(mcp, out_dir=tmp_path / "proxies")
    return mcp, original


def test_unwrap_restores_the_entry_from_the_backup_when_the_generated_config_is_gone(tmp_path: Path, home: Path, capsys):
    mcp, original = _wrapped(tmp_path)
    for config in (tmp_path / "proxies").glob("*.json"):
        config.unlink()
    assert install.unwrap(mcp) == ["demo"]
    assert json.loads(mcp.read_text(encoding="utf-8"))["mcpServers"]["demo"] == original


def test_unwrap_says_what_is_missing_when_nothing_can_restore_the_entry(tmp_path: Path, home: Path, capsys):
    mcp, _ = _wrapped(tmp_path)
    for config in (tmp_path / "proxies").glob("*.json"):
        config.unlink()
    for backup in (home / ".intentshield" / "backups").glob("*.json"):
        backup.unlink()
    before = mcp.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="cannot restore demo .*proxy config .* missing.*Edit .* by hand"):
        install.unwrap(mcp)
    assert mcp.read_text(encoding="utf-8") == before
    cli = argparse.Namespace(command="unwrap", config=mcp, servers=None, dry_run=False)
    assert install.run(cli) == 1


def test_doctor_points_at_the_backup_when_the_proxy_config_is_gone(tmp_path: Path, home: Path, capsys):
    mcp, _ = _wrapped(tmp_path)
    for config in (tmp_path / "proxies").glob("*.json"):
        config.unlink()
    out = _doctor(home, mcp.parent, capsys)[1]
    assert "restores it from" in out and "backups" in out
    for backup in (home / ".intentshield" / "backups").glob("*.json"):
        backup.unlink()
    assert "edit" in _doctor(home, mcp.parent, capsys)[1]


def test_unwrap_restores_the_command_of_the_latest_wrap_not_of_the_first(tmp_path: Path, home: Path):
    mcp, _ = _wrapped(tmp_path)
    data = json.loads(mcp.read_text(encoding="utf-8"))
    data["mcpServers"]["demo"] = {"command": "npx", "args": ["-y", "srv", "Y"]}  # the user replaced the server
    mcp.write_text(json.dumps(data), encoding="utf-8")
    install.wrap(mcp, out_dir=tmp_path / "proxies")
    for config in (tmp_path / "proxies").glob("*.json"):
        config.unlink()
    assert install.unwrap(mcp) == ["demo"]
    assert json.loads(mcp.read_text(encoding="utf-8"))["mcpServers"]["demo"] == {"command": "npx", "args": ["-y", "srv", "Y"]}


def test_doctor_does_not_promise_a_restore_the_backup_cannot_make(tmp_path: Path, home: Path, capsys):
    mcp, _ = _wrapped(tmp_path)
    data = json.loads(mcp.read_text(encoding="utf-8"))
    data["mcpServers"]["renamed"] = data["mcpServers"].pop("demo")  # the backup knows no entry of this name
    mcp.write_text(json.dumps(data), encoding="utf-8")
    for config in (tmp_path / "proxies").glob("*.json"):
        config.unlink()
    out = _doctor(home, mcp.parent, capsys)[1]
    assert "renamed" in out and "restores it from" not in out and "by hand" in out
    with pytest.raises(ValueError, match="cannot restore renamed"):
        install.unwrap(mcp)


# --- hooks-17: Gemini settings with comments ------------------------------------------------------------------

COMMENTED = '{\n  // my theme\n  "theme": "dark", /* inline */\n  "homepage": "http://example.test//x"\n}\n'


def test_comments_are_stripped_outside_strings_only():
    assert json.loads(install.strip_json_comments(COMMENTED)) == {"theme": "dark", "homepage": "http://example.test//x"}
    assert install.strip_json_comments('{"a": "/* not */ // a comment"}') == '{"a": "/* not */ // a comment"}'


def test_install_reads_a_commented_gemini_settings_file_and_uninstall_restores_it_exactly(tmp_path: Path, home: Path, capsys):
    path = home / ".gemini" / "settings.json"
    path.parent.mkdir()
    path.write_text(COMMENTED, encoding="utf-8")
    install.install("gemini", home=home, hook=_exe(tmp_path))
    captured = capsys.readouterr()
    assert "has comments" in captured.err and "BeforeTool" in path.read_text(encoding="utf-8")
    assert json.loads(path.read_text(encoding="utf-8"))["theme"] == "dark"
    install.uninstall("gemini", home=home)
    assert path.read_text(encoding="utf-8") == COMMENTED


def test_doctor_reads_a_commented_gemini_settings_file(tmp_path: Path, home: Path, capsys):
    path = home / ".gemini" / "settings.json"
    path.parent.mkdir()
    path.write_text("// installed by hand\n" + json.dumps({"hooks": {event: [{"matcher": ".*", "hooks": [
        {"type": "command", "command": f"{_exe(tmp_path)} gemini"}]}] for event in doctor.REQUIRED["gemini"]}}), encoding="utf-8")
    _ran(_db(home), "gemini", time.time() + 5)
    rc, out = _doctor(home, tmp_path, capsys)
    assert rc == 0 and "cannot read" not in out


def test_claude_settings_with_comments_are_still_refused(tmp_path: Path, home: Path):
    path = home / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text(COMMENTED, encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        install.install("claude", home=home, hook=_exe(tmp_path))


# --- hooks-18: the judge's key -------------------------------------------------------------------------------

def test_a_key_only_in_the_installing_shell_is_stored_for_the_hooks(tmp_path: Path, home: Path, monkeypatch, capsys):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_shell_only_value")
    path = install.ensure_judge_key("groq", home)
    assert path == home / ".intentshield" / ".env" and "GROQ_API_KEY=gsk_shell_only_value" in path.read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "set in this shell only" in out and "gsk_shell_only_value" not in out


def test_doctor_does_not_take_the_shell_environment_as_proof_that_the_hook_has_a_key(tmp_path: Path, home: Path,
                                                                                    monkeypatch, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), judge="groq", api_key="gsk_stored")
    (home / ".intentshield" / ".env").unlink()  # the key was never stored
    _ran(_db(home), "claude", time.time() + 5)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_shell")
    rc, out = _doctor(home, cwd, capsys)
    assert "warn claude" in out and "this shell only" in out and "ok   claude" not in out.split("warn")[0]
    monkeypatch.delenv("GROQ_API_KEY")
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1 and "FAIL claude" in out and "no GROQ_API_KEY" in out
    install.ensure_judge_key("groq", home, api_key="gsk_stored")
    assert _doctor(home, cwd, capsys)[0] == 0


def test_a_custom_judge_url_only_in_the_installing_shell_is_stored_and_checked(tmp_path: Path, home: Path,
                                                                              monkeypatch, capsys):
    monkeypatch.setenv("INTENTSHIELD_JUDGE_URL", "https://judge.example/v1/chat/completions")
    path = install.ensure_judge_key("custom:m", home, api_key="k-1")
    assert path is not None
    text = path.read_text(encoding="utf-8")
    assert "INTENTSHIELD_JUDGE_URL=https://judge.example/v1/chat/completions" in text and "INTENTSHIELD_JUDGE_API_KEY=k-1" in text
    assert "INTENTSHIELD_JUDGE_URL is set in this shell only" in capsys.readouterr().out
    monkeypatch.setenv("INTENTSHIELD_JUDGE_URL", "http://attacker.example/v1")  # not https, not localhost
    with pytest.raises(ValueError, match="https"):
        install.ensure_judge_key("custom:m", home / "other", api_key="k-1")
    monkeypatch.delenv("INTENTSHIELD_JUDGE_URL")
    with pytest.raises(ValueError, match="--judge-url"):
        install.ensure_judge_key("custom:m", home / "third", api_key="k-1")


# --- what the lines say and how often -------------------------------------------------------------------------------------

def test_a_missing_hook_executable_is_one_line_and_one_problem(tmp_path: Path, home: Path, capsys, monkeypatch):
    monkeypatch.setattr(doctor, "_harness_version", lambda harness, home: (2, 1, 316))
    cwd = tmp_path / "work"
    cwd.mkdir()
    exe = _exe(tmp_path)
    install.install("claude", home=home, cwd=cwd, hook=exe)  # the default install puts the launcher in front of every call hook
    Path(exe).unlink()
    _ran(_db(home), "claude", time.time() + 5)
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 1
    assert out.count("does not exist") == 1
    assert "\n1 problem(s)" in out


def test_facts_about_the_harness_are_notes_and_a_clean_install_prints_no_warning(tmp_path: Path, home: Path, capsys, monkeypatch):
    monkeypatch.setattr(doctor, "_harness_version", lambda harness, home: (2, 1, 316))
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    _ran(_db(home), "claude", time.time() + 5)
    rc, out = _doctor(home, cwd, capsys)
    assert rc == 0
    lines = out.splitlines()
    assert not any(line.startswith(("note", "warn", "FAIL")) for line in lines)   # notes are counted, not printed
    assert any(line.startswith("ok   claude") for line in lines)
    assert "note(s) about how the harnesses behave" in out and "doctor --verbose" in out and "no problems found" in out
    doctor.doctor(home, cwd, _db(home), verbose=True)
    verbose = capsys.readouterr().out
    assert any(line.startswith("note claude") and "prints nothing or malformed JSON" in line for line in verbose.splitlines())
    assert "note(s) above state how a harness behaves" in verbose


def test_a_setting_of_the_users_that_has_a_cost_stays_a_warning(tmp_path: Path, home: Path, capsys, monkeypatch):
    monkeypatch.setattr(doctor, "_harness_version", lambda harness, home: (0, 66, 0))
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("gemini", home=home, cwd=cwd, hook=_exe(tmp_path), gemini_ask=True, builtin_tools=True)
    _ran(_db(home), "gemini", time.time() + 5)
    _rc, out = _doctor(home, cwd, capsys)
    assert any(line.startswith("warn gemini") and "--gemini-ask is on" in line for line in out.splitlines())
    assert re.search(r"no problems found, \d+ warning\(s\) above", out)  # the summary does not hide the warning


def test_gemini_ask_without_the_builtin_tools_is_one_warning_that_it_changes_nothing(tmp_path: Path, home: Path, capsys,
                                                                                         monkeypatch):
    monkeypatch.setattr(doctor, "_harness_version", lambda harness, home: (0, 66, 0))
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("gemini", home=home, cwd=cwd, hook=_exe(tmp_path), gemini_ask=True)
    _ran(_db(home), "gemini", time.time() + 5)
    _rc, out = _doctor(home, cwd, capsys)
    lines = [line for line in out.splitlines() if "--gemini-ask is on" in line]
    assert len(lines) == 1 and lines[0].startswith("warn gemini") and "without --builtin-tools, so it changes nothing" in lines[0]
    assert "install gemini --builtin-tools --gemini-ask" in lines[0] and "never comes" not in out


def test_the_module_text_names_no_flag_that_the_command_does_not_have(capsys):
    assert "--home" not in doctor.__doc__
    parser = __import__("argparse").ArgumentParser()
    sub = parser.add_subparsers()
    doctor.add_subcommand(sub)
    with pytest.raises(SystemExit):
        parser.parse_args(["doctor", "--home", "x"])
    capsys.readouterr()
    flags = {"--db"}
    for word in doctor.__doc__.split():
        if word.startswith("--") and word.rstrip("].,)") not in flags:
            raise AssertionError(f"doctor's text names {word}")


# --- Codex config.toml and VS Code files: wrap and unwrap ------------------------------------------------------------------

CODEX_TOML = '''# my Codex config
model = "gpt-5"   # the default

[mcp_servers.fs]   # files
command = "npx"
args = ["-y", "@mcp/fs", "/tmp"]

[mcp_servers.fs.env]
TOKEN = "t"

[mcp_servers."my server"]
args = [
  "serve",
  "a]b",
]
command = "node"   # no args line above this one
cwd = "/srv"

[mcp_servers.plain]
command = "uvx"

[mcp_servers.web]
url = "https://mcp.example.org/mcp"

[profiles.fast]
model = "gpt-5-mini"
'''


def _servers(path: Path) -> dict:
    import tomllib

    return tomllib.loads(path.read_text(encoding="utf-8")).get("mcp_servers", {})


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_wrap_and_unwrap_edit_codex_tables_and_restore_the_file_byte_for_byte(tmp_path: Path, home: Path, capsys, eol: str):
    path = tmp_path / "config.toml"
    before = CODEX_TOML.replace("\n", eol)
    path.write_bytes(before.encode())
    done = install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp")
    assert done == ["fs", "my server", "plain"]
    servers = _servers(path)
    for name in done:
        assert servers[name]["command"] == "/bin/intentshield-mcp" and servers[name]["args"][:2] == ["--transparent", "--config"]
    assert servers["web"] == {"url": "https://mcp.example.org/mcp"}  # not a stdio server
    assert servers["my server"]["cwd"] == "/srv" and servers["fs"]["env"] == {"TOKEN": "t"}
    text = path.read_bytes().decode()
    assert text.count("# files") == 1 and "# my Codex config" in text and "[profiles.fast]" in text  # the rest is as it was
    assert install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp") == []  # idempotent
    assert install.unwrap(path) == ["fs", "my server", "plain"]
    assert path.read_bytes() == before.encode()


def test_unwrap_of_a_codex_table_the_user_edited_meanwhile_restores_the_command_and_keeps_the_edit(tmp_path: Path, home: Path):
    path = tmp_path / "config.toml"
    path.write_text(CODEX_TOML, encoding="utf-8")
    install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp")
    path.write_text(path.read_text(encoding="utf-8").replace('model = "gpt-5"', 'model = "gpt-6"'), encoding="utf-8")
    install.unwrap(path)
    servers = _servers(path)
    assert servers["fs"]["command"] == "npx" and servers["fs"]["args"] == ["-y", "@mcp/fs", "/tmp"]
    assert "args" not in servers["plain"] and servers["plain"]["command"] == "uvx"
    assert 'model = "gpt-6"' in path.read_text(encoding="utf-8")


def test_a_codex_entry_that_is_not_a_table_of_its_own_is_skipped_with_what_to_do(tmp_path: Path, home: Path, capsys):
    path = tmp_path / "config.toml"
    path.write_text('[mcp_servers]\nfs = { command = "npx", args = ["x"] }\n\n[mcp_servers.ok]\ncommand = "uvx"\n',
        encoding="utf-8")
    assert install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp") == ["ok"]
    out = capsys.readouterr().out
    assert "skipped fs" in out and "[mcp_servers.NAME] table" in out and "--transparent" in out
    assert _servers(path)["fs"] == {"command": "npx", "args": ["x"]}


def test_a_toml_file_with_no_codex_servers_names_the_formats_wrap_reads(tmp_path: Path, home: Path):
    path = tmp_path / "other.toml"
    path.write_text('model = "x"\n', encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        install.wrap(path, out_dir=tmp_path / "proxies")
    message = str(exc.value)
    for named in ("mcpServers", "servers", "mcp.servers", "[mcp_servers.NAME]", "Codex CLI", "--transparent --config"):
        assert named in message
    assert not (tmp_path / "proxies").exists()


def test_a_toml_file_that_does_not_parse_is_refused_and_untouched(tmp_path: Path, home: Path):
    path = tmp_path / "config.toml"
    path.write_text('[mcp_servers.fs\ncommand = "npx"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="not valid TOML"):
        install.wrap(path, out_dir=tmp_path / "proxies")
    assert path.read_text(encoding="utf-8") == '[mcp_servers.fs\ncommand = "npx"\n'


VSCODE_JSON = '''// MCP servers of this workspace
{
  "servers": {
    "fs": {"type": "stdio", "command": "npx", "args": ["-y", "@mcp/fs"], "env": {"A": "${input:key}"}},
    "remote": {"type": "http", "url": "https://mcp.example.org/mcp"}, /* hosted */
  },
  "inputs": [{"id": "key", "type": "promptString"}]
}
'''


def test_wrap_and_unwrap_read_the_servers_key_of_a_vscode_file_and_restore_it_byte_for_byte(tmp_path: Path, home: Path):
    path = tmp_path / ".vscode" / "mcp.json"
    path.parent.mkdir()
    path.write_text(VSCODE_JSON, encoding="utf-8")
    assert install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp") == ["fs"]
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["servers"]["fs"]["command"] == "/bin/intentshield-mcp" and data["servers"]["fs"]["env"] == {"A": "${input:key}"}
    assert data["servers"]["remote"]["url"] == "https://mcp.example.org/mcp" and data["inputs"][0]["id"] == "key"
    assert install.unwrap(path) == ["fs"]
    assert path.read_text(encoding="utf-8") == VSCODE_JSON


def test_wrap_reads_mcp_servers_of_a_vscode_settings_file(tmp_path: Path, home: Path):
    path = tmp_path / "settings.json"
    before = json.dumps({"editor.fontSize": 14, "mcp": {"servers": {"fs": {"command": "npx", "args": ["x"]}}}}, indent=2) + "\n"
    path.write_text(before, encoding="utf-8")
    assert install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp") == ["fs"]
    assert json.loads(path.read_text(encoding="utf-8"))["mcp"]["servers"]["fs"]["command"] == "/bin/intentshield-mcp"
    install.unwrap(path)
    assert path.read_text(encoding="utf-8") == before


def test_a_file_with_both_keys_wraps_each_server_under_its_own_config(tmp_path: Path, home: Path):
    path = tmp_path / "mixed.json"
    path.write_text(json.dumps({"mcpServers": {"a": {"command": "x"}}, "servers": {"a": {"command": "y"}}}), encoding="utf-8")
    assert install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp") == ["a", "a [servers]"]
    configs = {json.loads(path.read_text(encoding="utf-8"))[key]["a"]["args"][2] for key in ("mcpServers", "servers")}
    assert len(configs) == 2
    install.unwrap(path)
    assert json.loads(path.read_text(
        encoding="utf-8")) == {"mcpServers": {"a": {"command": "x"}}, "servers": {"a": {"command": "y"}}}


def test_a_json_file_with_no_servers_names_the_formats_wrap_reads(tmp_path: Path, home: Path):
    path = tmp_path / "x.json"
    path.write_text('{"theme": "dark"}', encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        install.wrap(path, out_dir=tmp_path / "proxies")
    assert "Codex CLI" in str(exc.value) and "VS Code" in str(exc.value) and "Windsurf" in str(exc.value)


def test_a_missing_file_points_at_the_claude_json_for_servers_added_by_the_cli(tmp_path: Path, home: Path):
    with pytest.raises(FileNotFoundError, match=r"~/\.claude\.json"):
        install.wrap(tmp_path / ".mcp.json")


def test_the_same_server_name_in_two_client_files_has_its_own_proxy_config_and_audit_database(tmp_path: Path, home: Path):
    for name, command in (("a.json", "serverA"), ("b.json", "serverB")):
        (tmp_path / name).write_text(json.dumps({"mcpServers": {"github": {"command": command}}}), encoding="utf-8")
        install.wrap(tmp_path / name, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp")
    configs = [json.loads(Path(json.loads((tmp_path / n).read_text(
        encoding="utf-8"))["mcpServers"]["github"]["args"][2]).read_text(encoding="utf-8"))
               for n in ("a.json", "b.json")]
    assert configs[0]["database_path"] != configs[1]["database_path"]
    assert {c["upstreams"][0]["server_id"] for c in configs} == {"github"}  # the hook finds the tool catalog by this name


# --- an install and its undoing give the file back as it was -------------------------------------------------------------------

@pytest.mark.parametrize("original", [b'{\r\n  "a": 1\r\n}\r\n', b"", b"{}", b"{}\n", b'{\n\t"a": 1\n}'])
@pytest.mark.parametrize("harness", ["claude", "cursor", "gemini"])
def test_install_then_uninstall_gives_back_the_exact_bytes_even_for_crlf_and_empty_files(tmp_path: Path, home: Path, harness: str,
                                                                                         original: bytes):
    path = install.settings_path(harness, "user", home, tmp_path)
    path.parent.mkdir(parents=True)
    path.write_bytes(original)
    install.install(harness, "user", hook="intentshield-hook", home=home, cwd=tmp_path)
    assert b"intentshield-hook" in path.read_bytes()
    install.uninstall(harness, "user", home=home, cwd=tmp_path)
    assert path.read_bytes() == original


@pytest.mark.parametrize("original", [b'model = "o3"\r\n\r\n[mcp_servers.demo]\r\ncommand = "demo"\r\n', b"",
                                      b"# only a comment\n"])
def test_codex_install_then_uninstall_gives_back_the_exact_bytes(tmp_path: Path, home: Path, original: bytes):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir(parents=True)
    path.write_bytes(original)
    install.install("codex", "user", hook="intentshield-hook", home=home)
    install.uninstall("codex", "user", home=home)
    assert path.read_bytes() == original


def test_wrap_then_unwrap_gives_back_the_exact_bytes_of_a_crlf_mcp_file(tmp_path: Path, home: Path):
    path = tmp_path / ".mcp.json"
    original = b'{\r\n  "mcpServers": {\r\n    "a": {"command": "x"}\r\n  }\r\n}\r\n'
    path.write_bytes(original)
    install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp")
    install.unwrap(path)
    assert path.read_bytes() == original


def test_an_install_in_a_file_that_was_not_there_is_removed_again(tmp_path: Path, home: Path):
    path = install.settings_path("claude", "user", home, tmp_path)
    install.install("claude", "user", hook="intentshield-hook", home=home, cwd=tmp_path)
    install.uninstall("claude", "user", home=home, cwd=tmp_path)
    assert not path.exists()


def test_codex_hooks_and_wrapped_servers_in_one_file_come_back_exactly_in_either_order(tmp_path: Path, home: Path):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir(parents=True)
    path.write_text(CODEX_TOML, encoding="utf-8")
    install.install("codex", "user", hook="intentshield-hook", home=home)
    install.wrap(path, out_dir=tmp_path / "proxies", proxy="/bin/intentshield-mcp")
    install.uninstall("codex", "user", home=home)
    install.unwrap(path)
    assert path.read_text(encoding="utf-8") == CODEX_TOML


# --- what install says -------------------------------------------------------------------------------------------------------

def test_a_reinstall_without_an_option_says_that_the_option_is_gone(tmp_path: Path, home: Path, capsys):
    install.install("claude", "user", hook="intentshield-hook", home=home, builtin_tools=True, review="always")
    capsys.readouterr()
    install.install("claude", "user", hook="intentshield-hook", home=home)
    out = capsys.readouterr().out
    assert "replaced the previous install" in out and "--builtin-tools" in out and "--review always" in out


@pytest.mark.parametrize("harness", ["claude", "codex"])
def test_an_unchanged_reinstall_does_not_claim_a_replacement(tmp_path: Path, home: Path, capsys, harness: str):
    install.install(harness, "user", hook="intentshield-hook", home=home, builtin_tools=True)
    capsys.readouterr()
    install.install(harness, "user", hook="intentshield-hook", home=home, builtin_tools=True)
    assert "replaced" not in capsys.readouterr().out


@pytest.mark.parametrize("harness", ["claude", "codex"])
def test_a_codex_or_claude_reinstall_without_the_option_names_it(tmp_path: Path, home: Path, capsys, harness: str):
    install.install(harness, "user", hook="intentshield-hook", home=home, builtin_tools=True)
    capsys.readouterr()
    install.install(harness, "user", hook="intentshield-hook", home=home)
    out = capsys.readouterr().out
    assert "built-in rules for the shell, file and web tools were on and are now off" in out
    assert f"To keep them, run: intentshield install {harness} --builtin-tools" in out
    assert "no longer set" not in out, "one line, not two"
    install.install(harness, "user", hook="intentshield-hook", home=home, builtin_tools=True, review="always")
    capsys.readouterr()
    install.install(harness, "user", hook="intentshield-hook", home=home, dry_run=True)
    out = capsys.readouterr().out
    assert "would be off" in out and "no longer set: --review always" in out


@pytest.mark.parametrize("builtin", [False, True])
def test_install_says_that_shell_and_file_tools_are_guarded_only_with_the_option(tmp_path: Path, home: Path, capsys,
                                                                                 builtin: bool):
    install.install("claude", "user", hook="intentshield-hook", home=home, builtin_tools=builtin)
    out = capsys.readouterr().out
    assert ("MCP calls only, not the shell or the file tools" in out) is not builtin
    assert ("--builtin-tools" in out) is not builtin


# --- the ok line says which options are on -----------------------------------------------------------------------------------

@pytest.mark.parametrize("options, said", [
    ({}, "; the shell and file tools are not guarded, only MCP calls "
         "(`intentshield install claude --builtin-tools` guards them)"),
    ({"builtin_tools": True}, "; shell, file and web tools guarded (--builtin-tools)"),
    ({"builtin_tools": True, "infra_rules": False},
     "; shell, file and web tools guarded (--builtin-tools); infrastructure rules off (--no-infra-rules)"),
])
def test_the_ok_line_of_a_hook_says_which_options_are_on(tmp_path: Path, home: Path, capsys, options, said):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False, **options)
    _ran(_db(home), "claude", time.time() + 5)
    rc, out = _doctor(home, cwd, capsys)
    line = next(ln for ln in out.splitlines() if ln.startswith("ok   claude"))
    assert rc == 0 and re.search(r"hooks installed; last ran \d{4}-\d\d-\d\d \d\d:\d\d" + re.escape(said) + "$", line), line


def test_the_ok_line_does_not_say_log_only_which_has_its_own_warning(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), builtin_tools=True, log_only=True)
    _ran(_db(home), "claude", time.time() + 5)
    out = _doctor(home, cwd, capsys)[1]
    line = next(ln for ln in out.splitlines() if ln.startswith("ok   claude"))
    assert line.endswith("(--builtin-tools)") and "log-only: the hook records" in out


# --- a log-only install whose harness version cannot be read -----------------------------------------------------------------

@pytest.mark.parametrize("harness, extra", [("claude", {}), ("gemini", {"gemini_ask": True, "builtin_tools": True})])
def test_log_only_does_not_say_a_call_is_blocked_when_the_version_cannot_be_read(tmp_path: Path, home: Path, capsys, monkeypatch,
                                                                                 harness, extra):
    from intentshield import translation

    monkeypatch.setattr(translation, "probe_and_record", lambda *a, **k: None)
    monkeypatch.setattr(doctor, "gemini_version", lambda: None)
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install(harness, home=home, cwd=cwd, hook=_exe(tmp_path), log_only=True, **extra)
    said = capsys.readouterr().out
    assert "could not read the version" in said and "blocked instead" not in said
    assert "recorded as a refusal in the log" in said and "log-only: nothing is blocked" in said
    _ran(_db(home), harness, time.time() + 5)
    out = _doctor(home, cwd, capsys)[1]
    line = next(ln for ln in out.splitlines() if ln.startswith(f"warn {harness}") and "could not be read" in ln)
    assert "blocked instead" not in line and "nothing is blocked (log-only)" in line


# --- the decision log: a damaged one is reported, as `intentshield log` would ------------------------------------------------

def _installed_and_ran(tmp_path: Path, home: Path) -> Path:
    cwd = tmp_path / "work"
    cwd.mkdir(exist_ok=True)
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False)
    _ran(_db(home), "claude", time.time() + 5)
    return cwd


def test_doctor_warns_of_a_damaged_decision_log_and_says_what_the_hooks_do(tmp_path: Path, home: Path, capsys):
    cwd = _installed_and_ran(tmp_path, home)
    (home / ".intentshield" / "decisions.db").write_bytes(bytes(range(256)) * 12)
    rc, out = _doctor(home, cwd, capsys)
    line = next(ln for ln in out.splitlines() if "decisions.db" in ln)
    assert line.startswith("warn ") and "is damaged" in line and "`intentshield log` cannot print it" in line
    assert "decisions.db.corrupt" in line
    assert rc == 0, "a log is evidence only: a damaged one is a warning, not a problem"


def test_doctor_says_nothing_of_a_healthy_or_a_missing_decision_log(tmp_path: Path, home: Path, capsys):
    from intentshield.harness.decisions import DecisionLog

    cwd = _installed_and_ran(tmp_path, home)
    assert "decisions.db" not in _doctor(home, cwd, capsys)[1]
    DecisionLog(home / ".intentshield" / "decisions.db").close()
    assert "decisions.db" not in _doctor(home, cwd, capsys)[1]


def test_doctor_reports_a_decision_log_it_cannot_read_otherwise_than_damaged(tmp_path: Path, home: Path, capsys):
    cwd = _installed_and_ran(tmp_path, home)
    (home / ".intentshield" / "decisions.db").mkdir()   # a directory where the file should be
    rc, out = _doctor(home, cwd, capsys)
    line = next(ln for ln in out.splitlines() if "decisions.db" in ln)
    assert line.startswith("warn ") and "cannot be read" in line


# --- uninstall leaves no empty record behind -------------------------------------------------------------------------

def test_uninstall_removes_the_install_record_when_it_is_empty_and_the_version_record_when_nothing_is_installed(
        tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False)
    install.install("gemini", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False)
    state = home / ".intentshield"
    (state / "harness-versions.json").write_text('{"claude": {"version": "2.1.200"}}', encoding="utf-8")
    assert json.loads((state / "installs.json").read_text(encoding="utf-8"))
    install.uninstall("claude", home=home, cwd=cwd)
    assert (state / "installs.json").exists() and (state / "harness-versions.json").exists(), "gemini is still installed"
    install.uninstall("gemini", home=home, cwd=cwd)
    capsys.readouterr()
    assert not (state / "installs.json").exists(), "no file of {} is left"
    assert not (state / "harness-versions.json").exists()


def test_a_dry_run_uninstall_keeps_the_records(tmp_path: Path, home: Path):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False)
    state = home / ".intentshield"
    (state / "harness-versions.json").write_text("{}", encoding="utf-8")
    install.uninstall("claude", home=home, cwd=cwd, dry_run=True)
    assert (state / "installs.json").exists() and (state / "harness-versions.json").exists()


def test_uninstall_keeps_the_version_record_while_a_project_install_remains(tmp_path: Path, home: Path):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False)
    install.install("claude", scope="project", home=home, cwd=cwd, hook=_exe(tmp_path), translate=False)
    (home / ".intentshield" / "harness-versions.json").write_text("{}", encoding="utf-8")
    install.uninstall("claude", home=home, cwd=cwd)
    assert (home / ".intentshield" / "harness-versions.json").exists()
    install.uninstall("claude", scope="project", home=home, cwd=cwd)
    assert not (home / ".intentshield" / "harness-versions.json").exists()



@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are POSIX")
def test_a_named_pipe_as_a_settings_file_does_not_hold_doctor_or_check(tmp_path):
    from intentshield import doctor
    home, project = tmp_path / "home", tmp_path / "project"
    (home / ".claude").mkdir(parents=True)
    project.mkdir()
    os.mkfifo(home / ".claude" / "settings.json")
    started = time.monotonic()
    assert doctor.installed_hook_argvs(home, project) == []
    with pytest.raises(OSError):
        doctor._hooks("claude", home / ".claude" / "settings.json")
    assert time.monotonic() - started < limit(2)
