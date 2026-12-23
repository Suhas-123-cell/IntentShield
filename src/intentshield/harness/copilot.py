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
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from intentshield import winpaths

_ARGUMENTS = {"path": "file_path", "file_text": "content", "old_str": "old_string", "new_str": "new_string"}
_FILE_TOOLS = frozenset({"Read", "Write", "Edit"})
_TYPED_INTO_A_SHELL = frozenset({"write_bash", "write_powershell"})
_RUNNING_SHELL = _TYPED_INTO_A_SHELL | {"read_bash", "read_powershell"}   # their results are what a command prints later
_SHELL_ID = re.compile(r"shellId: ([\w.-]{1,64})")
_GOES_ON = re.compile(r"<command (?:started in background|with shellId: \S{1,64} is still running)\b[^<>]{0,500}>\s*\Z")
_NOTE_CHARS = 600   # at the end of a result, where Copilot CLI writes about the shell; its longest note has 270
_ENTER = re.compile(r"\{(?:enter|return)\}|\r\n?", re.I)   # how the text for a running shell writes the key
_KEYS = re.compile(r"\{(?:up|down|left|right)\}|\x04", re.I)   # these type nothing
_ERASE = re.compile(r"(\{backspace\}|[\x08\x7f])", re.I)
_LINE_ENDS = re.compile(r"[\n\x03\x15]")   # Enter; and Ctrl-C and Ctrl-U, which drop what was typed
MAX_READINGS = 8   # of one tool's name: more are refused, as each is judged
# Copilot's own server for GitHub, which no config file of the user names.
_OWN_SERVERS = ("github-mcp-server",)
_MAX_CONFIG = 1_000_000


def _config_files(cwd: str) -> list[Path]:
    """Where Copilot CLI reads MCP servers: the user's file, and the two of a project, from ``cwd`` up to the repository's top."""
    home = os.environ.get("COPILOT_HOME", "").strip()
    files = [Path(os.path.expanduser(home) if home else Path.home() / ".copilot") / "mcp-config.json"]
    if (cwd := winpaths.posix(cwd)).startswith("/"):
        here = Path(winpaths.on_disk(cwd))
        for directory in (here, *here.parents)[:40]:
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


def _servers(files: list[Path], key: str = "mcpServers") -> set[str]:
    """The names of the servers that ``files`` hold under ``key``."""
    names = set[str]()
    for path in files:
        try:
            if not path.is_file() or path.stat().st_size > _MAX_CONFIG:   # a pipe would keep the hook waiting
                continue
            servers = _read(path.read_text(encoding="utf-8")).get(key)
        except (OSError, ValueError, AttributeError, RecursionError):
            continue
        names.update(servers if isinstance(servers, dict) else ())
    return names


def _splits(name: str, servers: Iterable[str], joint: str = "-") -> list[tuple[str, str]]:
    """``name`` as a tool of each of ``servers`` that it can be one of, the longest name of a server first."""
    written = {re.sub(r"[^\w-]", joint, server, flags=re.A) for server in servers}
    return [(server, name[len(server) + 1:]) for server in sorted(written, key=len, reverse=True)
            if server and name.startswith(server + joint) and len(name) > len(server) + 1]


def readings(name: str, cwd: str) -> tuple[list[tuple[str, str]], tuple[str, str] | None]:
    """The ways to read ``my-notes-read_note`` as (server, tool), the likeliest first; none for a name without a dash, which is a
    built-in tool. Copilot CLI joins the two with a dash and writes a dash for each character of a server's name that is no
    letter, digit, ``_`` or ``-``, so where the server's name ends is looked up in its config files. A name that only a
    repository's files have can have been written by the agent, or by who wrote the repository: it adds a way to read the tool's
    name and takes none away. A server that no file of the user names (a plugin's) can also end at the first dash. All of them are
    judged, and the strictest verdict counts. Also returned is the likeliest that owes nothing to a repository: the LLM judge is
    asked about that one alone."""
    user, *project = _config_files(cwd)
    mine, theirs = _splits(name, {*_OWN_SERVERS, *_servers([user])}), _splits(name, _servers(project))
    first = [] if mine else _splits(name, [name.partition("-")[0]])
    return list(dict.fromkeys([*mine, *theirs, *first])), next(iter(mine or first), None)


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
    """What ``as_claude`` returns, so that no event is converted twice: the text of an edit could then be read as a patch.
    ``also``: the other names (``server:tool``) that its MCP tool can have, and ``judge_as`` the one for the LLM judge
    (``readings``). ``typed``: what the call types into a shell that is running, None for any other call. They are no arguments,
    which the agent writes."""

    also: tuple[str, ...] = ()
    judge_as: str = ""
    typed: str | None = None


def other_names(event: dict[str, Any]) -> tuple[tuple[str, ...], str]:
    """The other names that the MCP tool of ``event`` can have and the one for the LLM judge, "" for the tool's own."""
    return (event.also, event.judge_as) if isinstance(event, _Converted) else ((), "")


def typed(event: dict[str, Any]) -> str | None:
    """What the call of ``event`` types into a running shell (Enter as a line end), or None for another call."""
    return event.typed if isinstance(event, _Converted) else None


def joined(before: str, text: str) -> str:
    """``text`` behind the part of a line that was typed ``before`` it, unless its first end of a line drops that part."""
    end = _LINE_ENDS.search(text)
    line = text if end is not None and end[0] != "\n" else before + text
    out: list[str] = []
    for piece in _ERASE.split(line):
        if not _ERASE.fullmatch(piece):
            out += piece
        elif out and out[-1] != "\n":
            out.pop()
    return "".join(out)


def unfinished(line: str) -> str:
    """The part of ``line``, typed into a shell, that no Enter has sent yet. A backslash before it takes the line on."""
    return _LINE_ENDS.split(line.replace("\\\n", ""))[-1]


def as_claude(event: dict[str, Any]) -> dict[str, Any]:
    """``event`` with the names Claude Code gives the same things. What cannot be read stays as it is, and is refused later."""
    if isinstance(event, _Converted):
        return event
    out, name, cwd = _Converted(event), event.get("tool_name"), str(event.get("cwd") or "")
    if started := parent(event):   # Copilot gives it a session of its own: what the main one has read holds for it too
        out["session_id"] = started
    given = event.get("tool_input")
    if isinstance(name, str) and name in _FILE_TOOLS:
        out["tool_name"], out["tool_input"] = _file_call(name, given)
    elif name in _RUNNING_SHELL and str(event.get("hook_event_name")).startswith("PostToolUse"):
        arguments = given if isinstance(given, dict) else {}   # the event does not say which command printed it
        out.typed = _typed(arguments)
        out.update(tool_name="Bash", tool_input={"shellId": arguments.get("shellId")})
    elif name in _TYPED_INTO_A_SHELL and isinstance(given, dict) and isinstance(given.get("input"), str):
        out.typed = _typed(given)
        out.update(tool_name="Bash", tool_input={"command": out.typed, "shellId": given.get("shellId")})
    elif name == "Grep" and isinstance(given, dict) and given.get("paths"):   # goes before a ``path``
        out["tool_input"] = {**{key: value for key, value in given.items() if key != "paths"}, "path": given["paths"]}
    elif isinstance(name, str) and not name.startswith("mcp__") and (named := readings(name, cwd))[0]:
        found, out.judge_as = named[0], ":".join(named[1] or ())
        out["tool_name"] = "mcp__{}__{}".format(*found[0])
        # a server with "__" in its name is cut there by who reads Claude Code's names, so its own reading goes along too
        out.also = tuple(f"{server}:{tool}" for server, tool in found if "__" in server or (server, tool) != found[0])
    result = event.get("tool_result")
    if "tool_response" not in event and result is not None:
        text = result.get("text_result_for_llm") if isinstance(result, dict) else None
        out["tool_response"] = result if text is None else text
    return out


def _typed(given: dict[str, Any]) -> str:
    return _KEYS.sub("", _ENTER.sub("\n", given["input"])) if isinstance(given.get("input"), str) else ""


def shell_id(arguments: dict[str, Any], text: Any) -> str:
    """The shell that ran a command: named in the call, else at the end of the result (``<command started in background with
    shellId: 0>``)."""
    if arguments.get("shellId") not in (None, ""):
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
