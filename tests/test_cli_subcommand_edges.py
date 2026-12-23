"""Edges of the ``intentshield`` command that a new user meets: what a stray argument or ``--version`` after a subcommand says,
the port the dashboard really gets, a reader that closes the pipe, one reason for a broken MCP entry in ``wrap``, ``scan`` and
``doctor``, the HTTP servers ``doctor`` cannot check, and a warning said once."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from intentshield import __main__ as cli
from intentshield import __version__, _launch, doctor, install, scan, wrap_hook


@pytest.fixture
def home(tmp_path: Path, monkeypatch) -> Path:
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: path))
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "INTENTSHIELD_JUDGE_URL"):
        monkeypatch.delenv(key, raising=False)
    return path


def _exe(tmp_path: Path) -> str:
    exe = tmp_path / "bin" / "intentshield-hook"
    exe.parent.mkdir(exist_ok=True)
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    return str(exe)


# --- a stray argument or --version after a subcommand ----------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["doctor", "--version"], ["scan", "--version"], ["install", "--version"],
                                  ["install", "claude", "--version"], ["wrap", "--version"], ["unwrap", "--version"],
                                  ["serve", "--version"], ["demo", "--version"]])
def test_version_after_a_subcommand_prints_the_version(argv, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(argv)
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == f"intentshield {__version__}"


@pytest.mark.parametrize("argv, command", [(["doctor", "extra"], "doctor"), (["demo", "x"], "demo"), (["scan", "--nope"], "scan"),
                                           (["serve", "8000"], "serve")])
def test_a_stray_argument_gets_that_subcommands_usage(argv, command, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(argv)
    err = capsys.readouterr().err
    assert stop.value.code == 2
    assert f"usage: intentshield {command}" in err
    assert f"intentshield {command}: error: unrecognized arguments:" in err


def test_a_stray_option_before_any_subcommand_gets_the_top_level_usage(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--nope"])
    assert "usage: intentshield [-h] [--version]" in capsys.readouterr().err


def test_the_version_option_is_not_listed_under_every_subcommand(capsys):
    with pytest.raises(SystemExit):
        cli.main(["doctor", "--help"])
    assert "--version" not in capsys.readouterr().out


# --- the dashboard port ----------------------------------------------------------------------------------------------------

def test_a_setting_the_server_refuses_to_start_with_is_one_line_and_no_traceback(monkeypatch, capsys):
    import uvicorn

    def refuse(*_a, **_k):   # what the app factory raises for an agent token with no control token
        raise ValueError("INTENTSHIELD_CONTROL_TOKEN is required when INTENTSHIELD_AGENT_TOKEN is set")

    monkeypatch.setattr(uvicorn, "run", refuse)
    monkeypatch.setattr(cli, "_port_problem", lambda port: "")
    with pytest.raises(SystemExit) as stop:
        cli.main(["serve", "--port", "18999"])
    assert stop.value.code == 1
    assert capsys.readouterr().err.strip().splitlines()[-1] == (
        "intentshield serve: INTENTSHIELD_CONTROL_TOKEN is required when INTENTSHIELD_AGENT_TOKEN is set")


def test_the_app_refuses_an_agent_token_with_no_control_token(tmp_path, monkeypatch):
    from intentshield.api import create_app

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="INTENTSHIELD_CONTROL_TOKEN is required when INTENTSHIELD_AGENT_TOKEN is set"):
        create_app(database_path=tmp_path / "a.db", agent_token="tok-agent-1234567890", control_token="")


@pytest.mark.parametrize("port", [0, -1, 65536, 99999])
def test_a_port_that_is_not_a_port_number_is_refused_in_one_line(port, monkeypatch, capsys):
    import uvicorn

    started: list[bool] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append(True))
    with pytest.raises(SystemExit) as stop:
        cli.main(["serve", "--port", str(port)])
    assert stop.value.code == 1 and not started
    captured = capsys.readouterr()
    assert captured.err.strip() == f"intentshield serve: port {port} is not a port number (use 1 to 65535)"
    assert captured.out == ""


# --- a reader that closes the pipe -----------------------------------------------------------------------------------------

def test_a_closed_pipe_is_survived_quietly_and_the_command_goes_on(monkeypatch):
    read, write = os.pipe()
    os.close(read)
    stream = os.fdopen(write, "w", encoding="utf-8")
    monkeypatch.setattr(sys, "stdout", stream)
    with _launch.closed_pipe_ok():
        print("first", flush=True)
        print("second")  # the command is not cut short
        sys.stdout.flush()
        assert sys.stdout is not stream
    assert sys.stdout is stream
    stream.close()  # nothing left to flush that would raise


@pytest.mark.parametrize("argv", [["doctor"], ["install", "claude", "--dry-run"], ["uninstall", "claude", "--dry-run"],
                                  ["demo"], ["log"]])
def test_piping_into_a_reader_that_has_gone_leaves_no_python_noise(argv, tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "INTENTSHIELD_PROXY_CONFIG": "",
           "INTENTSHIELD_CONTROL_TOKEN": "", "PYTHONPATH": str(Path(cli.__file__).parents[1])}
    proc = subprocess.Popen([sys.executable, "-m", "intentshield", *argv], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, cwd=tmp_path)
    assert proc.stdout is not None and proc.stderr is not None
    proc.stdout.close()  # `| head`, once it has read what it wants
    err = proc.stderr.read().decode()
    proc.stderr.close()
    proc.wait(timeout=120)
    assert "BrokenPipe" not in err and "Exception ignored" not in err and "Errno 32" not in err, err


# --- one reason for a broken MCP entry, in wrap, scan and doctor -----------------------------------------------------------

BROKEN = {"s": "oops", "d": {"args": ["x"]}, "e": {"command": ""}, "f": {"command": ["a", "b"]}}
REASONS = {"s": "the entry is not an object", "d": "the entry has no command or url", "e": "the entry has no command or url",
           "f": "command must be a string"}


def _mcp(tmp_path: Path, servers: dict) -> Path:
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def test_wrap_scan_and_doctor_give_a_broken_entry_the_same_reason(tmp_path: Path, home: Path, capsys):
    path = _mcp(tmp_path, {**BROKEN, "web": {"url": "https://example.com/mcp"}})
    wrapped = install.wrap(path, out_dir=tmp_path / "proxies", proxy="/opt/is/bin/intentshield-mcp", allow_ephemeral=True,
                           dry_run=True)
    said = capsys.readouterr().out
    assert wrapped.skipped  # a typo in the file is something to fix, so the exit status says so
    servers = {s.name: s for s in scan.discover(home, tmp_path, [path])}
    doctor.doctor(home, tmp_path, home / ".intentshield" / "hooks.db")
    seen = capsys.readouterr().out
    for name, reason in REASONS.items():
        assert f"skipped {name}: {reason}" in said, said
        assert servers[name].error == f"malformed entry: {reason}"
        assert f"{name} ({reason})" in seen, seen
    assert "skipped web: not a stdio server" in said and "malformed" not in said
    assert "web (" not in seen  # the HTTP server is listed on its own line, with no reason of a broken entry
    assert servers["web"].error is None


def test_a_server_given_by_httpurl_or_serverurl_is_remote_not_malformed(tmp_path: Path, home: Path, capsys):
    path = _mcp(tmp_path, {"g": {"httpUrl": "https://example.com/mcp"}, "w": {"serverUrl": "https://example.com/sse"}})
    wrapped = install.wrap(path, out_dir=tmp_path / "proxies", proxy="/opt/is/bin/intentshield-mcp", allow_ephemeral=True,
                           dry_run=True)
    said = capsys.readouterr().out
    assert not wrapped.skipped and said.count("not a stdio server") == 2


# --- doctor names the servers it cannot check ------------------------------------------------------------------------------

def test_doctor_names_the_http_servers_that_are_not_wrapped_and_says_so_in_its_last_line(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    (cwd / ".mcp.json").write_text(json.dumps({"mcpServers": {"web": {"url": "https://example.com/mcp"},
                                                              "docs": {"httpUrl": "https://example.com/d"}}}), encoding="utf-8")
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    capsys.readouterr()
    doctor.doctor(home, cwd, home / ".intentshield" / "hooks.db")
    lines = capsys.readouterr().out.splitlines()
    line = next(ln for ln in lines if "HTTP or SSE server(s)" in ln)
    assert "2 HTTP or SSE server(s) (docs, web) are not behind the proxy" in line
    assert "intentshield wrap --http" in line and "layers.md#a-server-with-a-login-or-over-sse" in line
    assert not line.startswith(("warn", "FAIL"))  # information, not a failure
    last = [ln for ln in lines if ln.startswith(("no problems found", "nothing is installed"))][0]
    assert "2 HTTP or SSE server(s) are not behind the proxy and were not checked" in last


def test_doctor_says_nothing_of_http_servers_when_there_are_none(tmp_path: Path, home: Path, capsys):
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    capsys.readouterr()
    doctor.doctor(home, cwd, home / ".intentshield" / "hooks.db")
    out = capsys.readouterr().out
    assert "HTTP or SSE" not in out


# --- a warning said once, and "just now" -----------------------------------------------------------------------------------

def test_an_install_a_moment_ago_is_installed_just_now(tmp_path: Path, home: Path, capsys, monkeypatch):
    monkeypatch.setattr(doctor, "_harness_version", lambda harness, home: (2, 1, 316))
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("claude", home=home, cwd=cwd, hook=_exe(tmp_path))
    capsys.readouterr()
    doctor.doctor(home, cwd, home / ".intentshield" / "hooks.db")
    out = capsys.readouterr().out
    assert "installed just now; no hook has run yet" in out and "minute(s) ago" not in out
    monkeypatch.setattr(install, "installed_at", lambda p, h: time.time() - 5 * 60)
    doctor.doctor(home, cwd, home / ".intentshield" / "hooks.db")
    assert "installed 5 minute(s) ago; no hook has run yet" in capsys.readouterr().out


def test_gemini_ask_with_an_unreadable_version_is_one_warning(tmp_path: Path, home: Path, capsys, monkeypatch):
    monkeypatch.setattr(doctor, "gemini_version", lambda: None)
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("gemini", home=home, cwd=cwd, hook=_exe(tmp_path), gemini_ask=True, builtin_tools=True)
    capsys.readouterr()
    doctor.doctor(home, cwd, home / ".intentshield" / "hooks.db")
    out = capsys.readouterr().out
    about = [ln for ln in out.splitlines()
             if ln.startswith("warn gemini") and ("--gemini-ask" in ln or "could not be read" in ln)]
    assert len(about) == 1, about
    assert "could not be read" in about[0] and "--gemini-ask cannot be checked" in about[0] and "never comes" in about[0]


def test_gemini_ask_with_a_readable_version_says_the_headless_wait_once(tmp_path: Path, home: Path, capsys, monkeypatch):
    monkeypatch.setattr(doctor, "_harness_version", lambda harness, home: (0, 66, 0))
    cwd = tmp_path / "work"
    cwd.mkdir()
    install.install("gemini", home=home, cwd=cwd, hook=_exe(tmp_path), gemini_ask=True, builtin_tools=True)
    capsys.readouterr()
    doctor.doctor(home, cwd, home / ".intentshield" / "hooks.db")
    out = capsys.readouterr().out
    assert len([ln for ln in out.splitlines() if "never comes" in ln]) == 1, out


# --- the wrap-hook shim ----------------------------------------------------------------------------------------------------

def test_wrap_hook_answers_version_when_it_is_the_only_argument(capsys):
    wrap_hook.main(["--version"])
    assert capsys.readouterr().out.strip() == f"intentshield wrap-hook {__version__}"


def test_wrap_hook_version_with_a_value_is_still_the_harness_build(capsys):
    args = wrap_hook.build_parser().parse_args(["--harness", "claude", "--version", "2.1.316", "--", "guard"])
    assert args.version == "2.1.316"
    with pytest.raises(SystemExit) as stop:  # no --harness and no guard: as before, a usage error, not a version line
        wrap_hook.main(["--version", "2.1.316"])
    assert stop.value.code == 2
    assert __version__ not in capsys.readouterr().out


def test_both_wrap_hook_commands_answer_version(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1]), "HOME": str(tmp_path)}
    for argv, prog in (([sys.executable, "-m", "intentshield", "wrap-hook", "--version"], "intentshield wrap-hook"),
                       ([sys.executable, "-m", "intentshield.wrap_hook", "--version"], "intentshield wrap-hook")):
        done = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120, check=False)
        assert done.returncode == 0 and done.stdout.strip() == f"{prog} {__version__}", done.stderr
