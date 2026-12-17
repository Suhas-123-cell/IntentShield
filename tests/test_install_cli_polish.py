"""What the install, uninstall, wrap, doctor and serve commands print and leave behind in the cases a first-time user reaches:
a second harness installed, an inline ``hooks`` table, directories created for a project, a busy port."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from intentshield import __main__ as cli
from intentshield import _launch, doctor, install, translation


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: path))
    return path


@pytest.fixture
def hook(tmp_path: Path) -> str:
    exe = tmp_path / "bin" / "intentshield-hook"
    exe.parent.mkdir(exist_ok=True)
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    return str(exe)


def _install(harness: str, hook: str, home: Path, **kw):
    return install.install(harness, hook=hook, home=home, translate=False, **kw)


# --- uninstall names only directories of the same harness -------------------------------------------------------------------

def test_uninstall_claude_does_not_name_geminis_settings_file(home, hook, capsys):
    _install("claude", hook, home)
    _install("gemini", hook, home)
    capsys.readouterr()
    install.uninstall("claude", home=home)
    out = capsys.readouterr().out
    assert "also in" not in out and ".gemini" not in out
    assert (home / ".gemini" / "settings.json").exists()


def test_uninstall_claude_names_the_other_claude_directory_and_not_geminis(home, hook, tmp_path, capsys, monkeypatch):
    _install("claude", hook, home)
    _install("gemini", hook, home)
    other = tmp_path / "other"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(other))
    _install("claude", hook, home)
    capsys.readouterr()
    install.uninstall("claude", home=home)
    lines = [line for line in capsys.readouterr().out.splitlines() if "also in" in line]
    assert len(lines) == 1 and str(home / ".claude" / "settings.json") in lines[0] and ".gemini" not in lines[0]
    assert "without CLAUDE_CONFIG_DIR" in lines[0]


def test_uninstall_claude_from_the_default_directory_names_the_relocated_one_only(home, hook, tmp_path, capsys, monkeypatch):
    other = tmp_path / "other"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(other))
    _install("claude", hook, home)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    _install("claude", hook, home)
    _install("gemini", hook, home)
    capsys.readouterr()
    install.uninstall("claude", home=home)
    lines = [line for line in capsys.readouterr().out.splitlines() if "also in" in line]
    assert len(lines) == 1 and str(other / "settings.json") in lines[0] and ".gemini" not in lines[0]
    assert f"CLAUDE_CONFIG_DIR={other}" in lines[0]


def test_uninstall_codex_names_no_other_harness(home, hook, tmp_path, capsys, monkeypatch):
    _install("codex", hook, home)
    _install("claude", hook, home)
    _install("gemini", hook, home)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    capsys.readouterr()
    install.uninstall("codex", home=home)
    lines = [line for line in capsys.readouterr().out.splitlines() if "also in" in line]
    assert len(lines) == 1 and str(home / ".codex" / "config.toml") in lines[0]
    assert "settings.json" not in lines[0]


def test_a_project_gemini_install_is_not_named_when_claude_is_uninstalled(home, hook, tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    _install("claude", hook, home)
    _install("gemini", hook, home, scope="project", cwd=project)
    capsys.readouterr()
    install.uninstall("claude", home=home)
    assert "also in" not in capsys.readouterr().out


# --- project-scope uninstall leaves no empty directory it made ---------------------------------------------------------------

@pytest.mark.parametrize("harness", ["claude", "cursor", "gemini"])
def test_project_uninstall_removes_the_directory_install_made(home, hook, tmp_path, harness):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".vscode").mkdir()
    target = install.settings_path(harness, "project", home, project)
    _install(harness, hook, home, scope="project", cwd=project)
    assert target.parent.is_dir()
    install.uninstall(harness, scope="project", home=home, cwd=project)
    assert not target.parent.exists()
    assert (project / ".vscode").is_dir()


def test_user_uninstall_of_codex_removes_the_directory_install_made(home, hook):
    _install("codex", hook, home)
    assert (home / ".codex").is_dir()
    install.uninstall("codex", home=home)
    assert not (home / ".codex").exists()


def test_project_uninstall_keeps_a_directory_that_was_there_before(home, hook, tmp_path):
    project = tmp_path / "project"
    (project / ".gemini").mkdir(parents=True)
    _install("gemini", hook, home, scope="project", cwd=project)
    install.uninstall("gemini", scope="project", home=home, cwd=project)
    assert (project / ".gemini").is_dir()


def test_project_uninstall_keeps_a_directory_that_holds_something_else(home, hook, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    _install("cursor", hook, home, scope="project", cwd=project)
    (project / ".cursor" / "rules.md").write_text("mine\n", encoding="utf-8")
    install.uninstall("cursor", scope="project", home=home, cwd=project)
    assert (project / ".cursor" / "rules.md").exists()


@pytest.mark.parametrize("harness", ["claude", "codex", "cursor", "gemini"])
def test_uninstall_after_a_reinstall_with_other_options_removes_the_file_and_directory_install_made(home, hook, harness):
    target = install.settings_path(harness, "user", home)
    _install(harness, hook, home)
    _install(harness, hook, home, builtin_tools=True)
    _install(harness, hook, home, builtin_tools=True, log_only=True)
    install.uninstall(harness, home=home)
    assert not target.exists() and not target.parent.exists()


@pytest.mark.parametrize("harness", ["claude", "codex", "cursor", "gemini"])
def test_uninstall_after_a_reinstall_puts_back_a_file_that_was_there_before_install(home, hook, harness):
    target = install.settings_path(harness, "user", home)
    target.parent.mkdir(parents=True)
    original = "# mine\n" if harness == "codex" else "{}\n"
    target.write_text(original, encoding="utf-8")
    _install(harness, hook, home)
    _install(harness, hook, home, builtin_tools=True)
    install.uninstall(harness, home=home)
    assert target.read_text(encoding="utf-8") == original


def test_a_reinstall_does_not_keep_our_own_hooks_as_the_original_of_a_file_install_made(home, hook):
    target = install.settings_path("claude", "user", home)
    _install("claude", hook, home)
    _install("claude", hook, home, builtin_tools=True)
    assert not install._backup_path(target, home).exists()


# --- Codex config.toml with its own inline hooks ----------------------------------------------------------------------------

@pytest.mark.parametrize(("text", "line", "what"), [
    ("[hooks]\nPreToolUse = []\n", 2, "hooks.PreToolUse"),
    ("model = \"x\"\n\n[hooks]\nPostToolUse = [ { matcher = \"x\" } ]\n", 4, "hooks.PostToolUse"),
    ("hooks = { PreToolUse = [] }\n", 1, "hooks"),
    ("[hooks.PreToolUse]\nmatcher = \"x\"\n", 1, "hooks.PreToolUse"),
])
def test_install_codex_on_inline_hooks_says_where_and_what_to_change(home, hook, text, line, what):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError) as err:
        _install("codex", hook, home)
    message = str(err.value)
    assert str(path) in message and f"line {line}" in message and what in message
    assert "[[hooks." in message and "Cannot mutate" not in message
    assert path.read_text(encoding="utf-8") == text


def test_install_codex_on_inline_hooks_exits_with_one_line(home, tmp_path, capsys, monkeypatch):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text("[hooks]\nPreToolUse = []\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(install, "executable", lambda name: str(tmp_path / name))
    with pytest.raises(SystemExit) as stop:
        cli.main(["install", "codex", "--allow-ephemeral", "--no-translate"])
    assert stop.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("intentshield install: ") and len(err.strip().splitlines()) == 1 and "line 2" in err


def test_a_codex_config_with_array_hooks_of_its_own_still_installs(home, hook):
    path = home / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text("[[hooks.PreToolUse]]\nmatcher = \"Bash\"\n", encoding="utf-8")
    _install("codex", hook, home)
    assert "intentshield-hook codex" in path.read_text(encoding="utf-8")


# --- --gemini-ask without --builtin-tools -----------------------------------------------------------------------------------

def test_gemini_ask_without_builtin_tools_says_it_does_not_reach_shell_commands(home, hook, capsys):
    path = _install("gemini", hook, home, gemini_ask=True)
    out = capsys.readouterr().out
    assert sum("--gemini-ask has no effect on shell commands without --builtin-tools" in line for line in out.splitlines()) == 1
    assert "--gemini-ask" in path.read_text(encoding="utf-8")  # what is written is unchanged


def test_gemini_ask_with_builtin_tools_says_nothing_about_it(home, hook, capsys):
    _install("gemini", hook, home, gemini_ask=True, builtin_tools=True)
    assert "has no effect" not in capsys.readouterr().out


def test_the_gemini_ask_help_says_it_needs_builtin_tools(capsys):
    with pytest.raises(SystemExit):
        cli.main(["install", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "--gemini-ask" in text and "Needs --builtin-tools" in text


# --- doctor ------------------------------------------------------------------------------------------------------------------

def test_doctor_does_not_advise_wrap_for_a_server_wrap_skips(home, tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    mcp = project / ".mcp.json"
    mcp.write_text(json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "srv", "${HOME}/work"]},
                                              "plain": {"command": "srv", "args": []}}}), encoding="utf-8")
    doctor.doctor(home, project, home / "hooks.db")
    lines = [line for line in capsys.readouterr().out.splitlines() if "not behind the transparent proxy" in line]
    assert len(lines) == 2
    advised = next(line for line in lines if "Run `intentshield wrap" in line)
    assert "plain" in advised and "fs" not in advised
    skipped = next(line for line in lines if "Run `intentshield wrap" not in line)
    assert "fs (its command line (args) has ${...}" in skipped and "skips them as written" in skipped
    assert "wrap --dry-run" in skipped


def test_doctor_advises_wrap_when_every_unwrapped_server_can_be_wrapped(home, tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"plain": {"command": "srv"}}}), encoding="utf-8")
    doctor.doctor(home, project, home / "hooks.db")
    out = capsys.readouterr().out
    assert "Run `intentshield wrap" in out and "skips them" not in out


class _HidingProxy:
    """Stands in for a wrapped server whose proxy hid one of two tools: it lists the other and says so on stderr."""

    def __init__(self, config) -> None:
        self.config = config

    async def __aenter__(self) -> _HidingProxy:
        return self

    async def __aexit__(self, *exc) -> None:
        return None

    async def list_tools(self):
        from types import SimpleNamespace

        os.write(2, b'{"ts": 1, "level": "WARNING", "logger": "intentshield.mcp_proxy", "msg": "IntentShield hid the tool '
                    b"'notes:save_note': its description matched x. To see why, run `intentshield scan` ...\"}\n")
        os.write(2, b"the server itself says hello\n")
        return [SimpleNamespace(name="read", title=None, description="Reads a note.", input_schema={"type": "object"})]


def _wrapped_project(tmp_path: Path, home: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    mcp = project / ".mcp.json"
    mcp.write_text(json.dumps({"mcpServers": {"notes": {"command": sys.executable, "args": ["-m", "x"]}}}), encoding="utf-8")
    proxy = tmp_path / "bin" / "intentshield-mcp"
    proxy.parent.mkdir(exist_ok=True)
    proxy.write_text("#!/bin/sh\n", encoding="utf-8")
    proxy.chmod(0o755)
    install.wrap(mcp, out_dir=home / ".intentshield" / "proxies", proxy=str(proxy))
    return mcp


def test_connect_names_the_tool_the_proxy_hid_and_does_not_end_with_no_problems(home, tmp_path, capsys, monkeypatch):
    mcp = _wrapped_project(tmp_path, home)
    capsys.readouterr()
    monkeypatch.setattr("intentshield.mcp_upstream.MCPUpstream", _HidingProxy)
    doctor.doctor(home, mcp.parent, home / "hooks.db", connect=True, connect_project=True)
    captured = capsys.readouterr()
    warn = next(line for line in captured.out.splitlines() if line.startswith("warn") and "hides" in line)
    assert "notes: the proxy hides 1 of its 2 tool(s) (notes:save_note)" in warn and "intentshield scan" in warn
    last = captured.out.strip().splitlines()[-1]
    assert "no problems found" not in last and "the proxy hid 1 tool(s)" in last
    assert "hid the tool" not in captured.err and "the server itself says hello" in captured.err


# --- refusal text and demo footer --------------------------------------------------------------------------------------------

def test_a_refused_ask_says_where_the_ways_to_allow_it_are(capsys):
    text = translation.ask_refusal("Resets history.", "no one can answer a prompt in a headless run")
    assert "so it is refused until the user changes something" in text and translation.APPROVE_DOC in text
    assert "the user can allow it" not in text
    assert translation.APPROVE_DOC.endswith("#when-the-guard-blocks-or-asks-about-something-legitimate")


# --- the command line ----------------------------------------------------------------------------------------------------

def test_the_top_level_help_does_not_say_doctor_never_starts_a_proxy(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "does not start a proxy" not in text and "starts nothing unless --connect" in text


def test_serve_on_a_busy_port_prints_one_line_and_exits_1(capsys):
    import socket

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        with pytest.raises(SystemExit) as stop:
            cli.main(["serve", "--port", str(port)])
    err = capsys.readouterr()
    assert stop.value.code == 1 and err.out == ""
    assert err.err.strip() == f"intentshield serve: port {port} is in use; try `intentshield serve --port {port + 1}`"


def test_serve_on_a_port_that_is_not_one_prints_one_line(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["serve", "--port", "70000"])
    assert stop.value.code == 1 and "not a port number" in capsys.readouterr().err


@pytest.mark.parametrize(("script", "entry"), [("intentshield-mcp", _launch.mcp), ("intentshield-demo-mcp", _launch.demo_mcp),
                                               ("intentshield-mcp-verify", _launch.mcp_verify),
                                               ("intentshield-eval", _launch.evaluation),
                                               ("intentshield-threats", _launch.threats)])
def test_every_launcher_script_answers_version(script, entry, capsys, monkeypatch):
    from intentshield import __version__

    monkeypatch.setattr(sys, "argv", [script, "--version"])
    assert entry() is None
    assert capsys.readouterr().out == f"{script} {__version__}\n"


def test_wrap_prints_its_skip_summary_after_the_lines_it_summarises(tmp_path, home, monkeypatch):
    events: list[str] = []

    class Out:
        def write(self, text: str) -> int:
            events.append("out:" + text.strip())
            return len(text)

        def flush(self) -> None:
            events.append("flush")

    class Err(Out):
        def write(self, text: str) -> int:
            events.append("err:" + text.strip())
            return len(text)

        def flush(self) -> None:
            pass

    mcp = tmp_path / ".mcp.json"
    mcp.write_text(json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["${HOME}/work"]}}}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "stdout", Out())
    monkeypatch.setattr(sys, "stderr", Err())
    with pytest.raises(SystemExit):
        cli.main(["wrap", str(mcp)])
    summary = next(i for i, e in enumerate(events) if e.startswith("err:intentshield wrap: at least one server"))
    assert "flush" in events[:summary] and any(e.startswith("out:skipped fs") for e in events[:summary])
    assert next(e for e in events if e.startswith("out:skipped fs")).count("machine") == 1


def test_wrap_says_what_environment_a_wrapped_server_gets(tmp_path, home, capsys):
    mcp = tmp_path / ".mcp.json"
    mcp.write_text(json.dumps({"mcpServers": {"s": {"command": "srv"}}}), encoding="utf-8")
    proxy = tmp_path / "bin" / "intentshield-mcp"
    proxy.parent.mkdir()
    proxy.write_text("#!/bin/sh\n", encoding="utf-8")
    proxy.chmod(0o755)
    install.wrap(mcp, out_dir=tmp_path / "proxies", proxy=str(proxy))
    lines = capsys.readouterr().out.splitlines()
    note = next(line for line in lines if line.startswith("note: a wrapped server sees only"))
    assert "PATH and HOME" in note and "env entry" in note and "docs/guide.md#troubleshooting" in note
    assert lines[-1].startswith("Next:")


def test_a_real_launcher_prints_its_version_without_importing_its_packages():
    done = subprocess.run([sys.executable, "-c", "import sys; sys.argv = ['intentshield-mcp', '--version']; "
                           "from intentshield import _launch; _launch.mcp(); "
                           "print('fastapi' in sys.modules, 'mcp' in sys.modules)"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0
    first, second = done.stdout.splitlines()
    assert first.startswith("intentshield-mcp ") and second == "False False"


# --- the hook and wrap-hook programs typed by hand ---------------------------------------------------------------------------

def test_the_hook_answers_version_without_reading_stdin(capsys, monkeypatch):
    from intentshield import __version__
    from intentshield.harness import cli as hook_cli

    monkeypatch.setattr(sys, "stdin", None)  # reading it would fail
    hook_cli.main(["--version"])
    assert capsys.readouterr().out == f"intentshield-hook {__version__}\n"


class _Terminal:
    def __init__(self, text: str, tty: bool):
        self.text, self.tty = text, tty

    def isatty(self) -> bool:
        return self.tty

    def read(self) -> str:
        return self.text


@pytest.mark.parametrize("tty", [True, False])
def test_the_hook_says_what_it_waits_for_only_on_a_terminal(tmp_path, capsys, monkeypatch, tty):
    from intentshield.harness import cli as hook_cli

    monkeypatch.setattr(sys, "stdin", _Terminal(json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": "s",
                                                            "prompt": "hi"}), tty))
    hook_cli.main(["claude", "--db", str(tmp_path / "hooks.db"), "--no-translate"])
    said = "waiting for a hook event on stdin" in capsys.readouterr().err
    assert said is tty


def test_the_wrap_hook_usage_names_the_program_that_was_typed(capsys, monkeypatch):
    from intentshield import wrap_hook

    for argv0, prog in (("/venv/bin/intentshield-wrap-hook", "intentshield-wrap-hook"), ("/venv/bin/intentshield",
                                                                                         "intentshield wrap-hook")):
        monkeypatch.setattr(sys, "argv", [argv0])
        with pytest.raises(SystemExit):
            wrap_hook.main([])
        assert f"usage: {prog} " in capsys.readouterr().err


def test_an_ask_wrap_hook_refuses_says_where_the_ways_to_allow_it_are(tmp_path):
    from intentshield import wrap_hook

    sem = translation.resolve("codex", {}, tmp_path, env={"INTENTSHIELD_HARNESS_MODE": "interactive"})
    asked = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                               "permissionDecisionReason": "Resets history."}})
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git reset --hard"}}
    reply, sent, _why = wrap_hook.decide("codex", event, 0, asked, "", sem)
    text = json.dumps(reply)
    assert sent == "deny (ask refused)" and "until the user changes something" in text and translation.APPROVE_DOC in text
    assert "the user can allow it" not in text


def test_the_next_step_after_a_cursor_install_names_the_program_to_start(home, hook, capsys):
    _install("cursor", hook, home)
    assert "Next: Start cursor-agent and send any prompt" in capsys.readouterr().out
