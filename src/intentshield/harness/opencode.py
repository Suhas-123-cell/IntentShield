"""OpenCode: the events that IntentShield's plugin sends, written as those of Claude Code.

OpenCode has no hook command; ``intentshield install opencode`` writes a small plugin (``install/opencode_plugin.js``) that
sends each prompt, call and result to ``intentshield-hook opencode`` with the event names of Claude Code and the tool names and
arguments of OpenCode, and applies the reply. A plugin cannot ask the user, so an ask is a refusal. The names were read from
OpenCode 1.19.6 itself, run with a stub model (2026-12-23).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from intentshield import winpaths

from . import copilot

_TOOLS = {"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "grep": "Grep", "webfetch": "WebFetch",
          "websearch": "WebSearch", "apply_patch": "apply_patch",
          "lsp": "Read"}   # the language server reads the file that it is given
_ARGUMENTS = {"filePath": "file_path", "oldString": "old_string", "newString": "new_string", "replaceAll": "replace_all",
              "patchText": "input"}
_RESOURCES = {"read_mcp_resource": "ReadMcpResourceTool", "list_mcp_resources": "ListMcpResourcesTool",
              "list_mcp_resource_templates": "ListMcpResourcesTool"}
# Its other tools with a "_" in the name: a tool of an MCP server only when a server's name fits.
_OWN_TOOLS = frozenset({"plan_exit", "task_status", "repo_clone", "repo_overview"})
_CONFIG_NAMES = ("opencode.json", "opencode.jsonc")
MAX_LISTED = 200   # server names taken from one event


def _config_files(cwd: str) -> tuple[list[Path], list[Path]]:
    """Where OpenCode reads MCP servers: (the user's files, those of the project from ``cwd`` up to the repository's top)."""
    base = os.environ.get("XDG_CONFIG_HOME", "").strip()
    config = Path(base) if base else Path.home() / ".config"
    folders = [config / "opencode", Path.home() / ".opencode"]
    if extra := os.environ.get("OPENCODE_CONFIG_DIR", "").strip():
        folders.append(Path(os.path.expanduser(extra)))
    user = [folder / name for folder in folders for name in ("config.json", *_CONFIG_NAMES)]
    if named := os.environ.get("OPENCODE_CONFIG", "").strip():
        user.append(Path(os.path.expanduser(named)))
    project: list[Path] = []
    if (cwd := winpaths.posix(cwd)).startswith("/"):
        here = Path(winpaths.on_disk(cwd))
        for directory in (here, *here.parents)[:40]:
            project += [folder / name for folder in (directory, directory / ".opencode") for name in _CONFIG_NAMES]
            if (directory / ".git").exists():
                break
    return user, project


def readings(name: str, cwd: str, listed: list[str], guess: bool = True
             ) -> tuple[list[tuple[str, str]], tuple[str, str] | None]:
    """The ways to read ``my-notes_read_note`` as (server, tool), the likeliest first. OpenCode joins the two with a ``_`` and
    writes a ``_`` for each character that is no letter, digit, ``_`` or ``-``, so where the server's name ends is looked up
    in its config files and in the servers it ``listed`` to the plugin. As for Copilot CLI (``copilot.readings``), a name that
    a repository can have set adds a way to read the tool and takes none away, and all ways are judged. With ``guess``, a
    server that no file of the user names can also end at the first ``_``."""
    user, project = _config_files(cwd)
    mine = copilot._splits(name, copilot._servers(user, "mcp"), "_")
    theirs = copilot._splits(name, {*copilot._servers(project, "mcp"), *listed}, "_")
    first = [] if mine or not guess else copilot._splits(name, [name.partition("_")[0]], "_")
    return list(dict.fromkeys([*mine, *theirs, *first])), next(iter(mine or first), None)


def as_claude(event: dict[str, Any]) -> dict[str, Any]:
    """``event`` with the names Claude Code gives the same things. What cannot be read stays as it is, and is refused later."""
    if isinstance(event, copilot._Converted):
        return event
    out = copilot._Converted(event)
    name, given = event.get("tool_name"), event.get("tool_input")
    if not isinstance(name, str):
        return out
    if name in _TOOLS:
        out["tool_name"] = _TOOLS[name]
        if isinstance(given, dict):
            out["tool_input"] = {_ARGUMENTS.get(key, key): value for key, value in given.items()}
    elif name in _RESOURCES:
        out["tool_name"] = _RESOURCES[name]
    elif name == "task" and isinstance(given, dict):   # its ``command`` is the name of a slash command, not a shell's
        out["tool_input"] = {key: value for key, value in given.items() if key != "command"}
    elif "_" in name and not name.startswith("mcp__"):
        sent = event.get("mcp_servers")
        listed = [server for server in sent[:MAX_LISTED] if isinstance(server, str)] if isinstance(sent, list) else []
        found, judged = readings(name, str(event.get("cwd") or ""), listed, guess=name not in _OWN_TOOLS)
        if found:
            out.judge_as = ":".join(judged or ())
            out["tool_name"] = "mcp__{}__{}".format(*found[0])
            out.also = tuple(f"{server}:{tool}" for server, tool in found if "__" in server or (server, tool) != found[0])
    return out
