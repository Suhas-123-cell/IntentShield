"""IntentShield installed as a plugin of Claude Code (``plugins/claude-code`` here), as its settings files and records tell it.

The plugin carries the hooks of ``install claude --builtin-tools`` and no program: ``intentshield-hook`` comes from pipx or uv
and is found on PATH. Claude Code runs the plugin when ``enabledPlugins`` of a settings file holds ``intentshield@<marketplace>``
as true. Reads only; only the standard library is imported."""
from __future__ import annotations

import datetime
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import records
from .hooks import settings_path

PLUGIN = "intentshield"


@dataclass(frozen=True)
class Plugin:
    """One enabled IntentShield plugin."""
    key: str                  # intentshield@<marketplace>
    settings: Path            # the file whose ``enabledPlugins`` decides it
    project: Path | None      # the directory it counts in, when a project's file decides it
    hooks: Path | None        # hooks.json of the copy Claude Code runs; None when no copy is installed
    since: float | None       # when Claude Code last installed or updated that copy


def _object(path: Path) -> dict[str, Any]:
    """The JSON object of ``path``; empty when it is not a plain file that holds one."""
    try:
        data = records._read_json(path, rewriting=False) if path.is_file() else {}
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def enabled_plugins(home: Path, cwd: Path) -> list[Plugin]:
    """The IntentShield plugins that Claude Code loads for a session in ``cwd``. The user's settings come first, then the
    project's, then the project's local file: the last one that names the plugin decides it."""
    user = settings_path("claude", "user", home, cwd)
    files: list[tuple[Path, Path | None]] = [(user, None)]
    files += [(p, cwd) for p in (cwd / ".claude" / "settings.json", cwd / ".claude" / "settings.local.json") if p != user]
    decided: dict[str, tuple[bool, Path, Path | None]] = {}
    for path, project in files:
        for key, on in _dict(_object(path).get("enabledPlugins")).items():
            if key.partition("@")[0] == PLUGIN and "@" in key:
                decided[key] = (on is True, path, project)
    return [_installed(key, settings, project, user.parent / "plugins")
            for key, (on, settings, project) in decided.items() if on]


def _installed(key: str, settings: Path, project: Path | None, plugins: Path) -> Plugin:
    """The copy of ``key`` that Claude Code reads: the one it recorded in ``installed_plugins.json``, or, for a marketplace added
    from a directory, the folder in that directory (Claude Code reads it there, not its copy)."""
    found = _dict(_object(plugins / "installed_plugins.json").get("plugins")).get(key)
    entries = [e for e in found if isinstance(e, dict)] if isinstance(found, list) else []
    mine = [e for e in entries if e.get("scope") == "user" or e.get("projectPath") == str(project or "")]
    if not (mine or entries):
        return Plugin(key, settings, project, None, None)
    entry = (mine or entries)[0]
    market = _dict(_object(plugins / "known_marketplaces.json").get(key.partition("@")[2]))
    relative = _dict(entry.get("entryDeclarations")).get("relativeSource")
    root = entry.get("installPath")
    if _dict(market.get("source")).get("source") == "directory" and isinstance(relative, str):
        root = str(Path(str(market.get("installLocation"))) / relative)
    try:
        stamp = str(entry.get("lastUpdated") or entry.get("installedAt"))
        since = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        since = None
    hooks = Path(root) / "hooks" / "hooks.json" if isinstance(root, str) and root else None
    return Plugin(key, settings, project, hooks, since)


def how_to_remove(plugin: Plugin) -> str:
    scope = "" if plugin.project is None else " --scope " + ("local" if plugin.settings.name == "settings.local.json"
                                                            else "project")
    return f"claude plugin uninstall {plugin.key}{scope}"
