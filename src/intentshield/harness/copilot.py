"""GitHub Copilot CLI: its hook events written as those of Claude Code, and the replies it reads.

With event names in Claude Code's spelling (``PreToolUse``) Copilot CLI also gives its built-in tools Claude Code's names. The
arguments, the results and the names of MCP tools stay its own. All of this was read from Copilot CLI 1.0.129 itself, run with a
stub model (2026-12-23), where it differs from its documentation: notes on a result or a prompt are read only at the top level
of a reply, not under ``hookSpecificOutput``.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

_ARGUMENTS = {"path": "file_path", "file_text": "content", "old_str": "old_string", "new_str": "new_string"}
_FILE_TOOLS = frozenset({"Read", "Write", "Edit"})
_TYPED_INTO_A_SHELL = frozenset({"write_bash", "write_powershell"})
_RUNNING_SHELL = _TYPED_INTO_A_SHELL | {"read_bash", "read_powershell"}   # their results are what a command prints later
_SHELL_ID = re.compile(r"shellId: ([\w.-]{1,64})")
_GOES_ON = re.compile(r"<command (?:started in background|with shellId: \S{1,64} is still running)\b[^<>]{0,500}>\s*\Z")
_NOTE_CHARS = 600   # at the end of a result, where Copilot CLI writes about the shell; its longest note has 270
_KEY = re.compile(r"\{(?:enter|return)\}", re.I)   # how the text for a running shell writes the key
# Copilot's own server for GitHub, which no config file of the user names.
_OWN_SERVERS = ("github-mcp-server",)
_MAX_CONFIG = 1_000_000


def _config_files(cwd: str) -> list[Path]:
    """Where Copilot CLI reads MCP servers: the user's file, and the two of a project, from ``cwd`` up to the repository's top."""
    home = os.environ.get("COPILOT_HOME", "").strip()
    files = [Path(os.path.expanduser(home) if home else Path.home() / ".copilot") / "mcp-config.json"]
    if cwd.startswith("/"):
        for directory in (Path(cwd), *Path(cwd).parents)[:40]:
            files += [directory / ".mcp.json", directory / ".github" / "mcp.json"]
            if (directory / ".git").exists():
                break
    return files


def _read(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:   # a project's file may have comments
        from intentshield.install import strip_json_comments  # not at the top: a hook starts for each call

        return json.loads(strip_json_comments(text))


def _servers(cwd: str) -> list[str]:
    """The names of the configured servers, the longest first."""
    names = set[str](_OWN_SERVERS)
    for path in _config_files(cwd):
        try:
            if not path.is_file() or path.stat().st_size > _MAX_CONFIG:   # a pipe would keep the hook waiting
                continue
            servers = _read(path.read_text(encoding="utf-8")).get("mcpServers")
        except (OSError, ValueError, AttributeError, RecursionError):
            continue
        names.update(servers if isinstance(servers, dict) else ())
    return sorted(names, key=len, reverse=True)


def split_tool(name: str, cwd: str) -> tuple[str, str] | None:
    """(server, tool) of ``my-notes-read_note``. Copilot CLI joins the two with a dash and writes a dash for each character of a
    server's name that is no letter, digit, ``_`` or ``-``, so the server is looked up in its config files. One that is in none of
    them (a plugin's) ends at the first dash. None: the name has no dash, so it is a built-in tool."""
    for server in _servers(cwd):
        written = re.sub(r"[^\w-]", "-", server, flags=re.A)
        if name.startswith(written + "-") and len(name) > len(written) + 1:
            return written, name[len(written) + 1:]
    server, dash, tool = name.partition("-")
    return (server, tool) if server and dash and tool else None


def sender(harness: str, event: dict[str, Any]) -> str:
    """The harness that sent ``event`` to the hook of ``harness``. Copilot CLI also runs the hooks in the
    ``.claude/settings.json`` of a repository, so an event for the hook of Claude Code can be Copilot's: each event of Claude Code
    names its transcript, and none has a time."""
    if harness == "claude" and "transcript_path" not in event and isinstance(event.get("timestamp"), str):
        return "copilot"
    return harness


def parent(event: dict[str, Any]) -> str:
    """The agent that started the subagent ``event`` comes from, by its session, or "" for the main session."""
    started = event.get("parent_agent_id")
    return started if event.get("agent_id") and isinstance(started, str) else ""


class _Converted(dict[str, Any]):
    """What ``as_claude`` returns, so that no event is converted twice: the text of an edit could then be read as a patch."""


def as_claude(event: dict[str, Any]) -> dict[str, Any]:
    """``event`` with the names Claude Code gives the same things. What cannot be read stays as it is, and is refused later."""
    if isinstance(event, _Converted):
        return event
    out, name = _Converted(event), event.get("tool_name")
    if started := parent(event):   # Copilot gives it a session of its own: what the main one has read holds for it too
        out["session_id"] = started
    given = event.get("tool_input")
    if isinstance(name, str) and name in _FILE_TOOLS:
        out["tool_name"], out["tool_input"] = _file_call(name, given)
    elif name in _RUNNING_SHELL and str(event.get("hook_event_name")).startswith("PostToolUse"):
        arguments = given if isinstance(given, dict) else {}   # the event does not say which command printed it
        out.update(tool_name="Bash", tool_input={"shellId": arguments.get("shellId"), "typed": _typed(arguments)})
    elif name in _TYPED_INTO_A_SHELL and isinstance(given, dict) and isinstance(given.get("input"), str):
        out.update(tool_name="Bash", tool_input={"command": _typed(given)})
    elif name == "Grep" and isinstance(given, dict) and given.get("paths"):   # goes before a ``path``
        out["tool_input"] = {**{key: value for key, value in given.items() if key != "paths"}, "path": given["paths"]}
    elif isinstance(name, str) and not name.startswith("mcp__") and (split := split_tool(name, str(event.get("cwd") or ""))):
        out["tool_name"] = f"mcp__{split[0]}__{split[1]}"
    result = event.get("tool_result")
    if "tool_response" not in event and result is not None:
        text = result.get("text_result_for_llm") if isinstance(result, dict) else None
        out["tool_response"] = result if text is None else text
    return out


def _typed(given: dict[str, Any]) -> str:
    return _KEY.sub("\n", given["input"]) if isinstance(given.get("input"), str) else ""


def shell_id(arguments: dict[str, Any], text: Any) -> str:
    """The shell that ran a command: named in the call, else at the end of the result (``<command started in background with
    shellId: 0>``)."""
    if arguments.get("shellId"):
        return str(arguments["shellId"])
    named = _SHELL_ID.findall(text[-_NOTE_CHARS:]) if isinstance(text, str) else []
    return named[-1] if named else ""


def goes_on(text: Any) -> bool:
    """The result is that of a command that has not ended. When it ends, Copilot CLI gives the model what it printed by itself,
    and no event carries that (measured)."""
    return isinstance(text, str) and _GOES_ON.search(text[-_NOTE_CHARS:]) is not None


def _file_call(name: str, given: Any) -> tuple[str, dict[str, Any]]:
    """(tool, arguments) of a call of a file tool. Copilot CLI runs a call that has names of its own and Claude Code's (``path``
    and ``file_path``), and goes by its own (measured), so those count. ``Edit`` is also its name for ``apply_patch``: a bare
    text, or an argument that begins like a patch and is none of an ordinary edit. No arguments, which the hook refuses: a call
    that is neither, or could be both."""
    texts = [given] if isinstance(given, str) else []
    if isinstance(given, dict):
        texts = [value for key, value in given.items() if key not in _ARGUMENTS and isinstance(value, str)]
    patches = [text for text in texts if name == "Edit" and text.lstrip().startswith("*** Begin Patch")]
    if len(patches) == 1 and "path" not in (given if isinstance(given, dict) else ()):
        return "apply_patch", {"input": patches[0]}
    if patches or not isinstance(given, dict):
        return name, {}
    own = {_ARGUMENTS[key]: value for key, value in given.items() if key in _ARGUMENTS}
    return name, {**{key: value for key, value in given.items() if key not in _ARGUMENTS}, **own}


def reply(name: str, answer: dict[str, Any] | None) -> dict[str, Any] | None:
    """The reply of the shared handler as Copilot CLI reads it (see the top of this file)."""
    if answer is None or name == "PreToolUse":
        return answer
    inner = answer.get("hookSpecificOutput") or {}
    out = {key: value for key, value in answer.items() if key != "hookSpecificOutput"}
    if inner.get("additionalContext"):
        out["additionalContext"] = inner["additionalContext"]
        if out.get("decision") == "block":   # then the reason is all that the model gets
            out["reason"] = out.get("reason") or inner["additionalContext"]
    return out or None
