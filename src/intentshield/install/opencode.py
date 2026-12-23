"""OpenCode: the plugin that ``install`` writes for it, and the ``mcp`` section of its config file.

OpenCode runs no hook commands, so the hooks are a plugin, ``opencode_plugin.js``, with the command of the hook written into
it. Its first line marks it as IntentShield's: ``install``, ``uninstall`` and ``doctor`` take no other file for it.
"""
from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any

MARK = "// intentshield-plugin:opencode"
PLUGIN_NAME = "intentshield.js"
TIMEOUT_MS = 40_000   # over the hook's own deadline: after it the plugin refuses the call itself
_SETTINGS = "const SETTINGS = "
_TEMPLATE = Path(__file__).with_name("opencode_plugin.js")


def config_dir(home: Path) -> Path:
    """OpenCode's folder for the user: ``opencode`` in ``XDG_CONFIG_HOME``, else in ``~/.config``."""
    base = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return (Path(base).expanduser() if base else home / ".config") / "opencode"


def config_files(home: Path, cwd: str) -> tuple[list[Path], list[Path]]:
    """Where OpenCode reads MCP servers: (the user's files, those of the project from ``cwd`` up to the repository's top). The
    hook, ``scan`` and ``doctor`` all read this list. ``cwd`` is a path of this machine, or "" for no project."""
    folders = [config_dir(home), home / ".opencode"]
    if extra := os.environ.get("OPENCODE_CONFIG_DIR", "").strip():
        folders.append(Path(os.path.expanduser(extra)))
    user = [folder / name for folder in folders for name in ("config.json", "opencode.json", "opencode.jsonc")]
    if named := os.environ.get("OPENCODE_CONFIG", "").strip():
        user.append(Path(os.path.expanduser(named)))
    project: list[Path] = []
    if cwd:
        here = Path(cwd)
        for directory in (here, *here.parents)[:40]:
            project += [folder / name for folder in (directory, directory / ".opencode")
                        for name in ("opencode.json", "opencode.jsonc")]
            if (directory / ".git").exists():
                break
    return user, project


def plugin_text(command: str, builtin_tools: bool, log_only: bool, timeout_ms: int = TIMEOUT_MS) -> str:
    """The plugin that runs ``command`` (as ``hooks.hook_command`` writes it) for each event, without a shell."""
    settings = {"command": shlex.split(command), "builtinTools": builtin_tools, "logOnly": log_only, "timeoutMs": timeout_ms}
    lines = _TEMPLATE.read_text(encoding="utf-8").split("\n")
    return "\n".join(_SETTINGS + json.dumps(settings) if line.startswith(_SETTINGS) else line for line in lines)


def read_plugin(path: Path) -> str | None:
    """The text of the plugin at ``path`` when it is IntentShield's, else None (no file, or another one)."""
    if not path.is_file() or path.stat().st_size > 1_000_000:
        return None
    text = path.read_bytes().decode("utf-8", "replace")
    return text if text.startswith(MARK) else None


def settings_of(text: str) -> dict[str, Any] | None:
    """What a plugin of ours was written with, or None when its line cannot be read."""
    line = next((line for line in text.split("\n") if line.startswith(_SETTINGS)), "")
    try:
        settings = json.loads(line.removeprefix(_SETTINGS))
    except ValueError:
        return None
    command = settings.get("command") if isinstance(settings, dict) else None
    if not (isinstance(command, list) and command and all(isinstance(word, str) for word in command)):
        return None
    return dict(settings)


def command_of(text: str) -> str:
    """The hook command of a plugin of ours as one line, or ""."""
    settings = settings_of(text)
    return shlex.join(settings["command"]) if settings else ""


def is_current(text: str) -> bool:
    """``text`` is the plugin as this version writes it with the settings it holds: not edited, and not of an older version."""
    settings = settings_of(text)
    if settings is None:
        return False
    written = plugin_text(shlex.join(settings["command"]), bool(settings.get("builtinTools")), bool(settings.get("logOnly")),
                          settings.get("timeoutMs", TIMEOUT_MS))
    return text.replace("\r\n", "\n") == written


# --- the MCP servers of opencode.json --------------------------------------------------------------------------------
# ``"mcp": {NAME: {"type": "local", "command": [PROGRAM, ARG, ...], "environment": {...}}}``. ``wrap``, ``doctor`` and
# ``scan`` read a server as ``command``, ``args`` and ``env``, so it is turned into those on reading and back on writing.

def is_layout(data: Any, path: Path) -> bool:
    """The file holds its servers as OpenCode writes them: by its name, or by a ``command`` that is a list."""
    servers = data.get("mcp") if isinstance(data, dict) else None
    if not isinstance(servers, dict) or "servers" in servers:
        return False
    return path.name.startswith("opencode.") or any(
        isinstance(entry, dict) and isinstance(entry.get("command"), list) for entry in servers.values())


def listed_entry(entry: Any) -> Any:
    """One server as ``command``, ``args`` and ``env``. An entry that only switches a server on or off has neither."""
    if not isinstance(entry, dict):
        return entry
    out: dict[str, Any] = {}
    for key, value in entry.items():
        if key == "command" and isinstance(value, list) and value and all(isinstance(word, str) for word in value):
            out["command"] = value[0]
            if len(value) > 1:
                out["args"] = value[1:]
        elif key == "environment":
            out["env"] = value
        else:
            out[key] = value
    return out


def written_entry(entry: Any) -> Any:
    """A server of ``listed_entry`` as the file holds it."""
    if not isinstance(entry, dict):
        return entry
    out: dict[str, Any] = {}
    for key, value in entry.items():
        if key == "command" and isinstance(value, str):
            out["command"] = [value, *(entry.get("args") or [])]
        elif key == "env":
            out["environment"] = value
        elif key != "args":
            out[key] = value
    return out


def listed(data: dict[str, Any], path: Path) -> dict[str, Any]:
    if not is_layout(data, path):
        return data
    return {**data, "mcp": {name: listed_entry(entry) for name, entry in data["mcp"].items()}}


def written(data: dict[str, Any], path: Path) -> dict[str, Any]:
    if not is_layout(data, path):
        return data
    return {**data, "mcp": {name: written_entry(entry) for name, entry in data["mcp"].items()}}
