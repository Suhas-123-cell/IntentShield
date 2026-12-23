"""``intentshield scan``: find the MCP servers installed in agent harnesses and check them, offline.

It reads the MCP configs of Claude Code, Claude Desktop, Cursor, Gemini CLI, Codex CLI, Windsurf and VS Code
(or the files given), starts each stdio server as its client would (and connects to each Streamable HTTP one), lists its
tools and checks them with the guard's own rules. IntentShield sends nothing anywhere and needs no API key. A Streamable HTTP
server of a config is connected to with the headers the config names, as its client would; ``--no-connect`` avoids that. SSE
servers are listed as not scanned.

- **Config:** credentials written into it (``credentials``), and a file holding one that others can read; a remote server
  reached over plain http, a launcher that pipes a download into a shell, and a package, image or git source started
  with no fixed version (the last two are notes). None of these changes the exit status when it is a warning or a note.
- **Tools:** the poisoning rules on each description and schema, an instruction split across one server's
  tools, parameters that ask for the agent's own model, prompt or conversation, a tool naming another
  server's tool (shadowing) and a tool name two servers share.
- **Toxic flow:** one client that can read untrusted content, reach private data and send data out (the
  "lethal trifecta"). It is a property of the setup, not an attack: the hooks and the proxy break it at run
  time by tracking what an injected output touched. The role of a tool is read from more than its description,
  which the server writes and can word as it likes: also from the names and formats of its parameters, from
  the config entry, which the user wrote, and from the server being on another machine (see ``_roles``). A tool
  that shows none of this cannot be placed, and a note names such tools when they could be the missing role.
- **Changes since the last scan:** a tool description that changed after it was first seen (rug pull).
  The hashes are kept in ``~/.intentshield/scan-pins.json``.

``--accept SERVER --pins FILE`` scans nothing: it accepts the changed tools the MCP proxy holds back, in the proxy's own
pins file (``mcp_proxy.pins``).

Exit status: 0 when no error-level finding was made and at least one server was read; 1 when an error-level finding
remains; 2 when nothing could be scanned (no such file, a config that cannot be read, or every server failed to start or
was left unstarted because a config in the current directory named it).

Starting a server runs its code, as the client would, with a minimal environment (no API keys of yours);
``--no-connect`` checks the configs only. A server named by a config in the current directory is code the
repository chose, so it is started only with ``--connect-project``.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import stat
import sys
import tempfile
import tomllib
from collections.abc import Generator
from pathlib import Path
from typing import Any

from intentshield import credentials
from intentshield.install import (
    _entry_problem,
    is_remote,
    no_server_reason,
    opencode,
    relocated_client_files,
    strip_json_comments,
    switch_only,
)

from .launch import _entry_findings, safe_environment, upstream_config
from .model import _UNREADABLE_FIX, ADVICE, ERROR, NOTE, RULES, WARNING, Finding, Server, _clip, _plain
from .pins import accept, accept_changes, held_back_lines, load_pins, save_pins, waiting_changes
from .render import guarded, report, sarif
from .roles import _tool_findings, tool_digest

__all__ = ["ADVICE", "ERROR", "NOTE", "RULES", "WARNING", "Finding", "Server", "accept", "accept_changes", "add_subcommand",
           "discover", "guarded", "held_back_lines", "load_pins", "report", "run", "safe_environment", "sarif", "save_pins",
           "scan", "tool_digest", "upstream_config", "waiting_changes"]

# Where each client keeps its MCP servers: (client, path relative to home or cwd, key holding the servers).
_USER_CONFIGS = (
    ("claude-code", ".claude.json", "mcpServers"),
    ("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json", "mcpServers"),
    ("claude-desktop", ".config/Claude/claude_desktop_config.json", "mcpServers"),
    ("cursor", ".cursor/mcp.json", "mcpServers"),
    ("gemini-cli", ".gemini/settings.json", "mcpServers"),
    ("windsurf", ".codeium/windsurf/mcp_config.json", "mcpServers"),
    ("codex", ".codex/config.toml", "mcp_servers"),
    ("copilot-cli", ".copilot/mcp-config.json", "mcpServers"),
    ("opencode", ".config/opencode/opencode.json", "mcp"),   # all of its files: ``opencode.config_files``
)
_PROJECT_CONFIGS = (
    ("claude-code", ".mcp.json", "mcpServers"),
    ("cursor", ".cursor/mcp.json", "mcpServers"),
    ("gemini-cli", ".gemini/settings.json", "mcpServers"),
    ("vscode", ".vscode/mcp.json", "servers"),
    ("copilot-cli", ".github/mcp.json", "mcpServers"),
    ("opencode", "opencode.json", "mcp"),
)
# The files that CLAUDE_CONFIG_DIR, CODEX_HOME and COPILOT_HOME move, by name.
_MOVED = {".claude.json": ("claude-code", "mcpServers"), "config.toml": ("codex", "mcp_servers"),
          "mcp-config.json": ("copilot-cli", "mcpServers"), "opencode.json": ("opencode", "mcp")}


def discover(home: Path, cwd: Path, files: list[Path] | None = None) -> list[Server]:
    """The MCP servers of every config found, or of ``files`` (``mcpServers`` or ``servers`` JSON)."""
    found: list[Server] = []
    if files:
        sources = [("file", path, "", False) for path in files]
    else:
        moved = [(client, path, key, False) for path in relocated_client_files(home) for client, key in (_MOVED[path.name],)]
        sources = [(c, home / rel, key, False) for c, rel, key in _USER_CONFIGS] + moved + \
                  [(c, cwd / rel, key, True) for c, rel, key in _PROJECT_CONFIGS]
        theirs, ours = opencode.config_files(home, str(cwd))
        sources += [("opencode", path, "mcp", False) for path in theirs] + [("opencode", path, "mcp", True) for path in ours]
    seen: set[Path] = set()
    for client, path, key, project in sources:
        if not path.is_file() or (resolved := path.resolve()) in seen:  # in the home directory, a project file is the user's
            continue
        seen.add(resolved)
        try:
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".toml":
                data = tomllib.loads(text)
            else:
                try:
                    data = json.loads(text)
                except ValueError:  # Gemini CLI settings and VS Code's mcp.json may hold comments
                    data = json.loads(strip_json_comments(text))
        except (OSError, ValueError) as exc:
            fix = _UNREADABLE_FIX[isinstance(exc, OSError)]
            found.append(Server(client, path, "(config)", {}, error=f"unreadable: {exc}; {fix}", project=project))
            continue
        if not isinstance(data, dict):
            continue
        if key in ("mcp", "") and opencode.is_layout(data, path):   # OpenCode: a command is a list, a server can be off
            data = opencode.listed(data, path)
        groups = [data.get(key)] if key else [data.get("mcpServers"), data.get("servers"),
                                             data.get("mcp") if opencode.is_layout(data, path) else None]
        if client == "claude-code" and path.name == ".claude.json":
            # Claude Code's local scope: the servers it starts in this project.
            # (the user's own entries in their private file: not a repository's choice, so ``project`` stays as is)
            local = (data.get("projects") or {}).get(str(cwd))
            groups.append(local.get("mcpServers") if isinstance(local, dict) else None)
        for group in groups:
            for name, entry in (group or {}).items() if isinstance(group, dict) else ():
                if switch_only(entry):
                    continue
                # An entry that is not a server (no command or url, or not an object) is listed with the reason `wrap` and
                # `doctor` give, not left out.
                reason = no_server_reason(entry) or ("" if is_remote(entry) else _entry_problem(entry))
                off = "switched off in the config (enabled: false)" if isinstance(entry, dict) and entry.get(
                    "enabled") is False and client == "opencode" else None
                found.append(Server(client, path, str(name), entry if isinstance(entry, dict) else {},
                                    error=f"malformed entry: {reason}" if reason else None, project=project, skipped=off))
    return found


@contextlib.contextmanager
def _server_stderr() -> Generator[Any, None, None]:
    """Collects what the servers started inside it write to stderr (their file descriptor 2 is this process's), so the reason
    a server did not start can be shown instead of lost in the terminal. Yields a callable returning the text so far."""
    try:
        sys.stderr.flush()
        saved = os.dup(2)
        capture = tempfile.TemporaryFile(mode="w+b")
    except OSError:  # no descriptor to redirect: the server's own output goes to the terminal, as before
        yield lambda: ""
        return
    try:
        os.dup2(capture.fileno(), 2)
        yield lambda: (capture.seek(0), capture.read(20_000))[1].decode("utf-8", "replace")
    finally:
        os.dup2(saved, 2)
        os.close(saved)
        capture.close()


def _stderr_reason(text: str) -> str:
    """One line of a server's stderr that says why it died: the first, or for a traceback its last."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ""
    line = lines[-1] if lines[0].startswith("Traceback") else lines[0]
    return _clip(credentials.mask(line))


async def _list_tools(server: Server, timeout: float) -> None:
    from intentshield.mcp_upstream import MCPUpstream, MCPUpstreamConfig

    try:
        config = upstream_config(server)
    except (TypeError, ValueError, AttributeError) as exc:  # "env" as a list, "args" as a number
        server.error = f"malformed entry: {type(exc).__name__}: {_clip(credentials.mask(str(exc)))}"
        return
    if config is None:
        server.error = "no stdio command or Streamable HTTP URL (SSE servers are not scanned)"
        return
    # The proxy's config refuses literal credentials so that none is written into its file; the scan writes
    # none, and starts the server with the entry's own environment and headers over a minimal inherited one.
    secrets: dict[str, Any] = {key: config.pop(key) for key in ("env", "headers") if key in config}
    try:
        async with asyncio.timeout(timeout):
            validated = MCPUpstreamConfig.model_validate(config).model_copy(update=secrets)
            async with MCPUpstream(validated) as upstream:
                server.tools = [{"name": t.name, "title": t.title, "description": t.description or "",
                                 "input_schema": t.input_schema, "annotations": t.annotations or {}}
                                for t in await upstream.list_tools()]
    except Exception as exc:  # one broken server must not stop the scan of the others
        server.error = f"{type(exc).__name__}: {_clip(credentials.mask(str(exc)))}"
        if isinstance(exc, TimeoutError) and not str(exc):  # a server that downloads its package on its first start is slow
            server.error = (f"TimeoutError: it did not list its tools within {timeout:g} s; start it once by hand, or scan "
                            "with a larger --timeout")


def _config_findings(servers: list[Server]) -> list[Finding]:
    findings: list[Finding] = []
    readable_paths: set[Path] = set()
    for server in servers:
        for credential, kind in credentials.find(server.entry).items():
            findings.append(Finding("hardcoded_credential", server.path, server.name,
                                    f"{credentials.masked(credential, kind)} in the server's config entry; "
                                    "reference an environment variable instead"))
            if os.name == "posix" and server.path.stat().st_mode & (stat.S_IRGRP | stat.S_IROTH):
                readable_paths.add(server.path)
        findings += _entry_findings(server)
    findings += [Finding("config_readable", path, "(config)", f"chmod 600 {path}") for path in sorted(readable_paths)]
    return findings


def scan(servers: list[Server], *, connect: bool = True, timeout: float = 30.0,
         pins: dict[str, str] | None = None, connect_project: bool = False, progress: bool = False) -> list[Finding]:
    """Findings for ``servers``; ``pins`` (tool key to hash) is compared and gains the tools first seen.
    A server of a project config is only started with ``connect_project``. With ``progress``, a line on stderr names each
    server before it is started (the caller says so only for a terminal)."""
    for server in servers:
        if server.project and not connect_project and server.error is None:
            server.skipped = ("named by a config in the current directory, so not started "
                              "(pass --connect-project to start it)")
    if connect:
        todo = [s for s in servers if s.error is None and s.skipped is None]
        for at, server in enumerate(todo, 1):
            if progress:   # before the capture below takes the descriptor
                print(_plain(f"scanning {server.name} ({at}/{len(todo)}, up to {timeout:g} s) ..."), file=sys.stderr,
                      flush=True)
            with _server_stderr() as seen:
                asyncio.run(_list_tools(server, timeout))
                heard = seen() if server.error else ""
            if heard and (why := _stderr_reason(heard)):
                server.error = f"{server.error}; the server's stderr says: {why}"
    findings = _config_findings(servers) + _tool_findings(servers, {} if pins is None else pins)
    findings += [Finding("not_scanned", s.path, s.name, s.error or s.skipped or "") for s in servers
                 if s.error or (s.skipped and connect)]
    return findings


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser("scan", help="find the MCP servers your agents use and check their tools (no API key)",
                       epilog="exit status: 0 nothing wrong found, 1 an error-level finding or the pins could not be saved "
                              "(with --fail-on warning, also a warning), 2 nothing could be scanned (a missing or unreadable "
                              "config, or no server was started)")
    p.add_argument("files", nargs="*", type=Path, help="MCP config files to scan instead of the installed ones")
    p.add_argument("--no-connect", action="store_true", help="check the configs only; start no server")
    p.add_argument("--connect-project", action="store_true",
                   help="also start the servers named by configs in the current directory (.mcp.json, ...): "
                        "code the repository chose, run with your user rights")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("--fail-on", choices=("error", "warning"), default="error",
                   help="the lowest finding that makes the exit status 1 (default error)")
    p.add_argument("--timeout", type=float, default=30.0, help="seconds per server (default 30)")
    p.add_argument("--pins", type=Path, default=Path.home() / ".intentshield" / "scan-pins.json",
                   help="where tool hashes are kept between scans")
    p.add_argument("--no-pins", action="store_true", help="neither read nor update the pins")
    p.add_argument("--update-pins", action="store_true",
                   help="accept every tool as it is now, for later scans; a tool the proxy blocks needs --accept")
    p.add_argument("--accept", metavar="SERVER",
                   help="accept the changed tools of SERVER that the MCP proxy is holding back (`intentshield doctor` lists "
                        "them). --pins names the proxy's pins file when it is not in ~/.intentshield/proxies. Nothing is scanned")


def run(args: argparse.Namespace) -> int:
    if getattr(args, "accept", None):  # a caller may build the Namespace by hand
        return accept(args.accept, args.pins)
    home, cwd = Path.home(), Path.cwd()
    absent = [str(path) for path in args.files or [] if not Path(path).is_file()]
    if absent:  # a named file that is not there must not end as a green "no MCP configs found"
        print("intentshield scan: no such file: " + ", ".join(absent), file=sys.stderr)
        return 2
    servers = discover(home, cwd, args.files or None)
    saved = load_pins(args.pins) if not args.no_pins else {}
    pins: dict[str, str] = {} if args.update_pins else saved
    findings = scan(servers, connect=not args.no_connect, timeout=args.timeout, pins=pins,
                    connect_project=args.connect_project, progress=sys.stderr.isatty())
    skipped = [s for s in servers if s.skipped and not args.no_connect]
    if skipped and args.format != "text":  # the text report says this itself
        print(f"intentshield scan: {len(skipped)} server(s) in a config of the current directory were not started: it is code "
              "the repository chose. Run `intentshield scan --connect-project` to start them, or name one file: "
              f"`intentshield scan {skipped[0].path}`", file=sys.stderr)
    pins_kept = True
    if not args.no_pins and not args.no_connect and any(s.tools for s in servers):
        if args.update_pins:
            # Accept what was seen: a server that did not start (or was skipped) keeps its baseline, and a server
            # that did start keeps only the tools it lists now.
            # A key is client|path|name|tool and a name may hold "|": a key belongs to the server with the longest
            # matching prefix, so the baseline of server "a|x" is not taken for one of server "a".
            prefixes = {f"{s.client}|{s.path}|{s.name}|": not s.error and not s.skipped for s in servers}

            def owner_started(key: str) -> bool:
                owner = max((p for p in prefixes if key.startswith(p)), key=len, default=None)
                return owner is not None and prefixes[owner]
            pins = {**{k: v for k, v in saved.items() if not owner_started(k)}, **pins}
        try:
            save_pins(args.pins, pins)
        except OSError as exc:  # the scan itself ran: say that the baseline was not kept, and why
            print(f"intentshield scan: could not save the tool hashes to {args.pins} ({exc.strerror or exc}); tools that changed "
                  "since this scan will not be noticed. Give --pins a file in a directory you can write, or --no-pins "
                  "to leave them out", file=sys.stderr)
            pins_kept = False
    if args.format == "json":
        print(json.dumps({"servers": [{"client": s.client, "config": str(s.path), "name": s.name,
                                       "tools": len(s.tools), "error": s.error, "skipped": s.skipped}
                                      for s in servers],
                          "findings": [f.as_dict() for f in findings]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(sarif(findings), indent=2))
    else:
        print(report(servers, findings, home, connected=not args.no_connect))
    for _, held, command in held_back_lines(waiting_changes(home / ".intentshield" / "proxies")):
        print(f"intentshield scan: {held}. --update-pins does not release it: if you trust the new text, run `{command}` and "
              "restart the client", file=sys.stderr)
    failing = (ERROR, WARNING) if getattr(args, "fail_on", "error") == "warning" else (ERROR,)
    if any(f.level in failing for f in findings) or not pins_kept:  # no baseline was saved: a script must not read this as clean
        return 1
    # Servers were found but none was started or read: a green exit would say they were checked.
    if any(s.error and s.name == "(config)" for s in servers):  # a config that could not be read was not checked
        return 2
    return 2 if servers and not args.no_connect and all(s.error or s.skipped for s in servers) else 0
