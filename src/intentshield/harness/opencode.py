"""OpenCode: the events that IntentShield's plugin sends, written as those of Claude Code.

OpenCode has no hook command; ``intentshield install opencode`` writes a small plugin (``install/opencode_plugin.js``) that
sends each prompt, call and result to ``intentshield-hook opencode`` with the event names of Claude Code and the tool names and
arguments of OpenCode, and applies the reply. A plugin cannot ask the user, so an ask is a refusal. The names were read from
OpenCode 1.19.6 itself, run with a stub model (2026-12-23).
"""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from intentshield import winpaths
from intentshield.install.opencode import config_files

from . import copilot

if TYPE_CHECKING:
    from .guard import HarnessGuard

_TOOLS = {"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "grep": "Grep", "webfetch": "WebFetch",
          "websearch": "WebSearch", "apply_patch": "apply_patch",
          "lsp": "Read"}   # the language server reads the file that it is given
_ARGUMENTS = {"filePath": "file_path", "oldString": "old_string", "newString": "new_string", "replaceAll": "replace_all",
              "patchText": "input"}
_RESOURCES = {"read_mcp_resource": "ReadMcpResourceTool", "list_mcp_resources": "ListMcpResourcesTool",
              "list_mcp_resource_templates": "ListMcpResourcesTool"}
# Its other tools with a "_" in the name: a tool of an MCP server only when a server's name fits.
_OWN_TOOLS = frozenset({"plan_exit", "task_status", "repo_clone", "repo_overview"})
# Built-in names with a "_" that the hook reads as its own tools; a server can be named so that its tool has the same name.
_BOTH = frozenset({"apply_patch", *_RESOURCES})
MAX_READ_CHARS = 1_000_000   # arguments times the ways to read the tool's name: more would outlast the hook's deadline
MAX_LISTED = 200   # server names taken from one event


def _config_files(cwd: str) -> tuple[list[Path], list[Path]]:
    cwd = winpaths.posix(cwd)
    return config_files(Path.home(), winpaths.on_disk(cwd) if cwd.startswith("/") else "")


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


class _Converted(copilot._Converted):
    twin: _Converted | None = None   # the same call read as one of an MCP server, when a built-in tool has its name too


def _as_mcp(out: _Converted, event: dict[str, Any], name: str) -> _Converted | None:
    """``out`` as a call of an MCP tool, or None when no server's name fits. When the plugin could not list the servers, a name
    that no config file explains can still be a tool of one, so it ends at its first ``_``; a built-in name of the hook or of
    OpenCode is read so only then."""
    sent = event.get("mcp_servers")
    unlisted = not isinstance(sent, list)
    listed = [server for server in sent[:MAX_LISTED] if isinstance(server, str)] if isinstance(sent, list) else []
    found, judged = readings(name, str(event.get("cwd") or ""), listed, guess=unlisted or name not in _OWN_TOOLS | _BOTH)
    if not found:
        return None
    out.judge_as = ":".join(judged or ())
    out["tool_name"] = "mcp__{}__{}".format(*found[0])
    out.also = tuple(f"{server}:{tool}" for server, tool in found if "__" in server or (server, tool) != found[0])
    return out


def as_claude(event: dict[str, Any]) -> _Converted:
    """``event`` with the names Claude Code gives the same things. What cannot be read stays as it is, and is refused later."""
    if isinstance(event, _Converted):
        return event
    out = _Converted(event)
    name, given = event.get("tool_name"), event.get("tool_input")
    if not isinstance(name, str):
        return out
    if name in _BOTH:
        out.twin = _as_mcp(_Converted(event), event, name)
    if name in _TOOLS:
        out["tool_name"] = _TOOLS[name]
        if isinstance(given, dict):
            out["tool_input"] = {_ARGUMENTS.get(key, key): value for key, value in given.items()}
    elif name in _RESOURCES:
        out["tool_name"] = _RESOURCES[name]
    elif name == "task" and isinstance(given, dict):   # its ``command`` is the name of a slash command, not a shell's
        out["tool_input"] = {key: value for key, value in given.items() if key != "command"}
    elif "_" in name and not name.startswith("mcp__"):
        _as_mcp(out, event, name)
    return out


def too_long(event: dict[str, Any], readings_of_name: int) -> str:
    """Why a call whose name can be read in several ways is refused for its size, or "": each way reads all of the arguments."""
    size = len(json.dumps(event.get("tool_input"), ensure_ascii=False, default=str))
    if readings_of_name < 2 or readings_of_name * size <= MAX_READ_CHARS:
        return ""
    return (f"IntentShield: the server names allow {readings_of_name} ways to read this tool's name and its arguments have "
            f"{size:,} characters, too much to check in time, so the call is refused. Send less at once.")


def _strength(reply: dict[str, Any] | None) -> int:
    said = (reply or {}).get("hookSpecificOutput") or {}
    if reply and (reply.get("decision") == "block" or said.get("permissionDecision") == "deny"):
        return 2
    return 1 if reply else 0


def judged(event: dict[str, Any], read: Callable[[dict[str, Any]], dict[str, Any] | None],
           guard: HarnessGuard) -> dict[str, Any] | None:
    """The reply to one event. A call that a built-in tool and an MCP server's tool can both be is read as each, and the
    stricter reply counts, with what the decision log takes from the guard."""
    first = as_claude(event)
    reply = read(first)
    if first.twin is None:
        return reply
    kept = guard.last_rule, guard.last_ask_refused
    other = read(first.twin)
    if _strength(other) > _strength(reply):
        return other
    guard.last_rule, guard.last_ask_refused = kept
    return reply
