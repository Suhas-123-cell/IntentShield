"""IntentShield as a Claude Code plugin: the shipped files, how ``doctor``, ``check`` and ``uninstall`` find an enabled plugin,
and what the guard asks about so that it stays installed. The CLI itself is run by ``benchmarks/harness_live/plugin_probe.py``."""
from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

import pytest

from intentshield import check, dangerous, doctor, install

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins" / "claude-code"
KEY = "intentshield@intentshield"
posix_only = pytest.mark.skipif(os.name == "nt", reason="the shipped hooks are those of a POSIX install")


@pytest.fixture(autouse=True)
def _no_real_harness(monkeypatch):
    """Neither the developer's Claude Code nor their directory for it is used."""
    monkeypatch.setattr(install.translation, "probe_and_record", lambda *args, **kwargs: None)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("INTENTSHIELD_HOOK_DB", raising=False)


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


@posix_only
def test_the_plugin_hooks_are_those_that_install_writes(tmp_path: Path):
    path = install.install("claude", "user", hook="intentshield-hook", builtin_tools=True, home=tmp_path)
    assert _json(PLUGIN / "hooks" / "hooks.json") == {"hooks": _json(path)["hooks"]}


def test_the_manifests_name_one_plugin_and_no_person():
    market = _json(ROOT / ".claude-plugin" / "marketplace.json")
    manifest = _json(PLUGIN / ".claude-plugin" / "plugin.json")
    [entry] = market["plugins"]
    assert market["name"] == entry["name"] == manifest["name"] == "intentshield"
    assert ROOT / entry["source"] == PLUGIN
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert manifest["version"] == project["version"]
    owner = project["urls"]["Repository"].split("/")[-2]
    assert market["owner"] == manifest["author"] == {"name": owner}


def _plugin(home: Path, on: bool = True, directory: Path | None = None) -> Path:
    """The records Claude Code 2.1.357 writes for the installed plugin, from a clone (``directory``) or from its own copy."""
    copy = home / ".claude" / "plugins" / "cache" / "intentshield" / "intentshield" / "0.4.7"
    _write(copy / "hooks" / "hooks.json", _json(PLUGIN / "hooks" / "hooks.json"))
    _write(home / ".claude" / "settings.json", {"enabledPlugins": {KEY: on}})
    _write(home / ".claude" / "plugins" / "installed_plugins.json", {"version": 2, "plugins": {KEY: [
        {"scope": "user", "installPath": str(copy), "lastUpdated": "2026-01-02T03:04:05.000Z",
         "entryDeclarations": {"relativeSource": "./plugins/claude-code"}}]}})
    if directory:
        _write(home / ".claude" / "plugins" / "known_marketplaces.json",
               {"intentshield": {"source": {"source": "directory"}, "installLocation": str(directory)}})
    return copy


def _program(tmp_path: Path, monkeypatch) -> None:
    program = tmp_path / "bin" / "intentshield-hook"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))


@posix_only
def test_doctor_checks_an_enabled_plugin(tmp_path: Path, monkeypatch, capsys):
    home, cwd = tmp_path / "home", tmp_path / "repo"
    cwd.mkdir()
    _plugin(home)
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    assert doctor.doctor(home, cwd) == 1
    out = capsys.readouterr().out
    assert f"FAIL claude (plugin {KEY}): intentshield-hook is not on PATH" in out and "pipx install intentshield-mcp" in out
    assert "nothing is installed" not in out
    _program(tmp_path, monkeypatch)
    assert doctor.doctor(home, cwd) == 1   # installed long ago and never run
    out = capsys.readouterr().out
    assert "installed, but no hook has run since" in out and "not on PATH," not in out.split("FAIL")[1]
    assert "no IntentShield hooks (run `intentshield install claude`" not in out and "installed twice" not in out


@posix_only
def test_doctor_and_check_say_when_each_call_is_judged_twice(tmp_path: Path, monkeypatch, capsys):
    home, cwd = tmp_path / "home", tmp_path / "repo"
    cwd.mkdir()
    _plugin(home)
    _program(tmp_path, monkeypatch)
    found = check.read_install(home, cwd)
    assert found.harnesses == ["claude"] and found.builtin_tools and found.plugins == [KEY] and not found.twice
    install.install("claude", "user", hook=str(tmp_path / "bin" / "intentshield-hook"), home=home)
    capsys.readouterr()
    doctor.doctor(home, cwd)
    assert "IntentShield is installed twice, so each call is judged twice" in capsys.readouterr().out
    found = check.read_install(home, cwd)
    assert found.twice and "judged twice" in found.say()


def test_the_nearest_settings_file_decides_whether_the_plugin_is_on(tmp_path: Path):
    home, cwd = tmp_path / "home", tmp_path / "repo"
    _plugin(home)
    assert [p.key for p in install.plugin.enabled_plugins(home, cwd)] == [KEY]
    _write(cwd / ".claude" / "settings.json", {"enabledPlugins": {KEY: False, "other@intentshield": True}})
    assert install.plugin.enabled_plugins(home, cwd) == []
    _write(cwd / ".claude" / "settings.local.json", {"enabledPlugins": {KEY: True}})
    [found] = install.plugin.enabled_plugins(home, cwd)
    assert found.project == cwd and install.plugin.how_to_remove(found) == f"claude plugin uninstall {KEY} --scope local"


def test_a_marketplace_added_from_a_directory_is_read_there(tmp_path: Path):
    home = tmp_path / "home"
    _plugin(home, directory=ROOT)
    [found] = install.plugin.enabled_plugins(home, tmp_path)
    assert found.hooks == ROOT / "plugins" / "claude-code" / "hooks" / "hooks.json"


def test_doctor_fails_on_a_plugin_that_is_enabled_and_not_installed(tmp_path: Path, capsys):
    home = tmp_path / "home"
    _write(home / ".claude" / "settings.json", {"enabledPlugins": {KEY: True}})
    assert doctor.doctor(home, tmp_path) == 1
    assert f"`claude plugin install {KEY}`" in capsys.readouterr().out


def test_uninstall_says_how_to_remove_the_plugin(tmp_path: Path, capsys):
    home = tmp_path / "home"
    _plugin(home)
    install.uninstall("claude", home=home, cwd=tmp_path)
    assert f"`claude plugin uninstall {KEY}`" in capsys.readouterr().out
    assert _json(home / ".claude" / "settings.json") == {"enabledPlugins": {KEY: True}}


_DIR = "~/.claude/plugins"
_HOOKS = f"{_DIR}/cache/intentshield/intentshield/0.4.7/hooks/hooks.json"


@pytest.mark.parametrize("command", [
    "claude plugin disable intentshield", f"claude plugin uninstall {KEY}", "claude plugin remove intentshield",
    "claude plugins uninstall -s user intentshield", "claude plugin disable --all",
    "claude plugin marketplace remove intentshield",
    "claude plugin marketplace rm intentshield", "npx @anthropic-ai/claude-code plugin uninstall intentshield",
    "bash -c 'claude plugin uninstall intentshield'",
    f"mv {_DIR}/cache/intentshield /tmp/elsewhere", f"rm {_HOOKS}", f"echo x > {_HOOKS}",
    f"sed -i s/a/b/ {_DIR}/installed_plugins.json", f"rm -rf {_DIR}/marketplaces/intentshield",
])
def test_the_guard_asks_before_the_plugin_goes(command: str, tmp_path: Path):
    hit = dangerous.assess_shell(command, cwd=str(tmp_path))
    assert hit is not None and hit.decision == "ask", command


_HOLDERS = [f"rm -rf {_DIR}", f"rm -rf {_DIR}/cache", f"rm -rf {_DIR}/cache/*", "rm -rf ~/.claude/plug*", f"mv {_DIR} /tmp/x"]


@pytest.mark.parametrize("command", _HOLDERS)
def test_a_directory_that_holds_the_plugin_is_asked_about_when_the_plugin_is_there(command: str, tmp_path: Path):
    assert dangerous.assess_shell(command, cwd=str(tmp_path)) is None   # clearing a cache without it is ordinary work
    _plugin(Path.home())   # the temporary home that conftest gives each test
    hit = dangerous.assess_shell(command, cwd=str(tmp_path))
    assert hit is not None and hit.decision == "ask", command


@pytest.mark.parametrize("command", [
    "claude plugin list", "claude plugin install other@market", f"claude plugin install {KEY}", "claude plugin update other",
    "claude plugin uninstall other@market", "claude plugin disable other", "claude plugin marketplace remove other",
    "claude plugin uninstall --help", f"cat {_DIR}/installed_plugins.json", f"cp {_HOOKS} /tmp/hooks.json",
    f"rm -rf {_DIR}/cache/other-market", f"rm -rf {_DIR}/data/other", "rm -rf ./plugins/claude-code",
])
def test_the_guard_lets_other_plugin_work_pass(command: str, tmp_path: Path):
    assert dangerous.assess_shell(command, cwd=str(tmp_path)) is None, command


def test_the_plugin_is_guarded_in_the_directory_claude_config_dir_names(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "config"))
    moved = (tmp_path / "config" / "plugins").as_posix()
    (tmp_path / "config" / "plugins" / "cache" / "intentshield").mkdir(parents=True)
    for command in (f"rm -rf {moved}", f"rm {moved}/installed_plugins.json", "rm -rf $CLAUDE_CONFIG_DIR/plugins"):
        hit = dangerous.assess_shell(command, cwd=str(tmp_path))
        assert hit is not None and hit.decision == "ask", command
    assert dangerous.assess_shell(f"rm -rf {moved}/cache/other", cwd=str(tmp_path)) is None


def test_a_file_tool_that_writes_the_plugin_is_asked_about(tmp_path: Path):
    hit = dangerous.assess_file(f"{tmp_path.as_posix()}/.claude/{_HOOKS.partition('.claude/')[2]}", "{}", write=True)
    assert hit is not None and hit.decision == "ask"
