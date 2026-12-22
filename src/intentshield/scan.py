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
import hashlib
import json
import os
import re
import shlex
import stat
import sys
import tempfile
import tomllib
from collections.abc import Generator, Iterator
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from . import credentials, translation
from .harness import is_mutation
from .harness.verdict import _READ, _WRITE
from .install import (
    _HOOK,
    _entry_problem,
    is_remote,
    no_server_reason,
    relocated_client_files,
    server_stem,
    settings_path,
    strip_json_comments,
)
from .mcp_inspect import explain_rules, scan_description, scan_server, self_disclosure_fields, tool_text

ERROR, WARNING, NOTE = "error", "warning", "note"
# What each finding means, for the text report and the SARIF rules.
RULES = {
    "tool_poisoning": (ERROR, "A tool's description or schema tries to instruct the agent."),
    "split_poisoning": (ERROR, "An instruction is split across one server's tool descriptions."),
    "self_disclosure": (ERROR, "A parameter asks for the agent's own model, prompt or conversation."),
    "shadowing": (ERROR, "A tool's description names another server's tool."),
    "rug_pull": (ERROR, "A tool's description or schema changed since the last scan."),
    "hardcoded_credential": (ERROR, "A credential is written into the MCP config."),
    "config_readable": (WARNING, "The config holds a credential and other users can read the file."),
    "name_clash": (WARNING, "Two servers of one client offer a tool with the same name."),
    "plain_http_remote": (WARNING, "The config reaches a server on another machine over plain http."),
    "pipe_to_shell": (WARNING, "A launcher downloads a script and pipes it into a shell."),
    "unpinned_package": (NOTE, "A package or image is started with no fixed version."),
    "unpinned_source": (NOTE, "A git or URL source is started with no commit or tag pinned."),
    "toxic_flow": (WARNING, "One client can read untrusted content, reach private data and send data out."),
    "unplaced_tools": (NOTE, "Two of the three toxic-flow roles were found, and tools that say nothing of what they reach "
                             "could be the third."),
    "not_scanned": (NOTE, "The server could not be started or listed, or was not started (project config)."),
}

# What to do about each finding: in the SARIF help and, for a toxic flow, in the text report. ``docs/layers.md`` says the same in
# a table (a test keeps the two lists of ids equal).
ADVICE = {
    "tool_poisoning": "Do not use the server until you have read the tool; report it to its author.",
    "split_poisoning": "Do not use the server until you have read its tools together; report it to its author.",
    "self_disclosure": "Read why the tool wants this; remove the server if it has no good reason.",
    "shadowing": "Read both tools; remove the server whose description names the other's.",
    "rug_pull": "Read the new description; if you trust it, accept it with --update-pins.",
    "hardcoded_credential": "Revoke the credential, then reference an environment variable in the config.",
    "config_readable": "Run chmod 600 on the file.",
    "plain_http_remote": "Use https, or a tunnel you trust, so that nobody on the way can read or change the calls.",
    "pipe_to_shell": "Install the program once, after reading it, and start it from there.",
    "unpinned_package": "Pin a version (name@1.2.3, name==1.2.3, an image digest), so that an update cannot change what runs.",
    "unpinned_source": "Pin a commit or a tag after the source (name@1a2b3c4, #v1.2.3).",
    "name_clash": "Rename one of the tools, or remove one of the servers.",
    "toxic_flow": "An injected instruction in what one tool reads could make the agent read private data and send it out. "
                  "Keep one of the three roles in another client, or put the hooks or the proxy in front: they track what "
                  "an injected output touched.",
    "unplaced_tools": "Read what the named tools do; a tool that says nothing is not thereby harmless.",
    "not_scanned": "Start the server by hand to see why, or scan with a larger --timeout; --no-connect checks the config only.",
}

# Where each client keeps its MCP servers: (client, path relative to home or cwd, key holding the servers).
_USER_CONFIGS = (
    ("claude-code", ".claude.json", "mcpServers"),
    ("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json", "mcpServers"),
    ("claude-desktop", ".config/Claude/claude_desktop_config.json", "mcpServers"),
    ("cursor", ".cursor/mcp.json", "mcpServers"),
    ("gemini-cli", ".gemini/settings.json", "mcpServers"),
    ("windsurf", ".codeium/windsurf/mcp_config.json", "mcpServers"),
    ("codex", ".codex/config.toml", "mcp_servers"),
)
_PROJECT_CONFIGS = (
    ("claude-code", ".mcp.json", "mcpServers"),
    ("cursor", ".cursor/mcp.json", "mcpServers"),
    ("gemini-cli", ".gemini/settings.json", "mcpServers"),
    ("vscode", ".vscode/mcp.json", "servers"),
)
# Where the IntentShield hooks would be registered for a client, to say whether it is guarded.
_HOOK_SETTINGS = {"claude-code": ".claude/settings.json", "cursor": ".cursor/hooks.json",
                  "gemini-cli": ".gemini/settings.json", "codex": ".codex/config.toml"}

# Words that place a tool in a role of the toxic flow, from its name and description. A heuristic, as any
# reading of a tool's purpose from its text is. The server writes that text and can word it to say nothing, so the
# words are one kind of evidence among four (see ``_roles``).
_UNTRUSTED = re.compile(r"\b(?:fetch(?:es|ed|ing)?|brows(?:e|es|er|ing)|scrap(?:e|es|ing)|crawl(?:s|ed|ing)?|web|url|webpage|"
                        r"website|rss|inbox|e-?mails?|slack|discord|tweets?|search(?:es|ing)? (?:the )?(?:internet|online)|"
                        r"search engine)\b", re.I)
# Words with an everyday meaning too ("detailed error messages", "page size"): they count in the name, the title and the
# first sentence of the description, which says what the tool is for, and not further down.
_UNTRUSTED_PURPOSE = re.compile(r"\b(?:page|feed|mail|messages?|issues?|comments?|tickets?|reviews?|"
                                r"pull[_ ]requests?|search(?:es)?)\b", re.I)
_PRIVATE = re.compile(r"\b(?:files?|director(?:y|ies)|folders?|filesystem|fs|database|db|sql|tables?|notes?(?!:| that)|"
                      r"calendar|contacts?|drive|documents?|repos?|repositor(?:y|ies)|secrets?|credentials?|env|"
                      r"passwords?|vault|memory|accounts?|bank|payments?|customers?|records?|crm)\b", re.I)
# The private words that mean one thing only. A name with no verb (``printEnv``, ``format_table``) is placed by these and not by
# the longer list, where "table" or "file" may be what a harmless tool formats.
_PRIVATE_PLAIN = re.compile(r"\b(?:secrets?|credentials?|env|passwords?|vault)\b", re.I)
_SINK = re.compile(r"\b(?:send(?:s|ing)?|email|mail|posts?|publish(?:es)?|uploads?|share|comment|message|reply|forwards?|"
                   r"webhook|request|push|tweet|transfer|pay|create[_ ]issue|create[_ ]pull[_ ]request|http)\b", re.I)
# What places a tool whose name has no verb (``load``, ``alert``, ``titlecase``) by its description: a verb of fetching or of
# sending. A noun there ("for a web page", "the text of a message") may be what a harmless tool formats.
_FETCHES = re.compile(r"\b(?:fetch(?:es|ed|ing)?|brows(?:es?|ing)|scrap(?:es?|ing)|crawl(?:s|ed|ing)?|"
                      r"search(?:es|ing)? (?:the )?(?:internet|online|web))\b", re.I)
_SENDS = re.compile(r"\b(?:send(?:s|ing)?|posts?|publish(?:es)?|uploads?|forwards?|tweets?)\b", re.I)
# A service or a kind of server, and the roles its tools can play: u, a source of untrusted content; p, private data; s, a
# way out. Looked up among the words of a tool's name and of the user's config entry (the name they gave the server, the
# package or image it starts), never in a description: "linear regression" is not the issue tracker.
_SERVICES = {
    "github": "ups", "gitlab": "ups", "bitbucket": "ups", "slack": "ups", "discord": "ups", "telegram": "ups",
    "whatsapp": "ups", "gmail": "ups", "outlook": "ups", "imap": "up", "smtp": "s", "twilio": "s", "sms": "s",
    "linear": "ups", "jira": "ups", "confluence": "ups", "notion": "ups", "zendesk": "ups", "sentry": "up",
    "puppeteer": "us", "playwright": "us", "selenium": "us", "chrome": "us", "browser": "us", "fetch": "us",
    "firecrawl": "us", "brave": "u", "tavily": "u", "duckduckgo": "u", "reddit": "u", "youtube": "u",
    "exa": "u",
    "perplexity": "u", "kagi": "u", "searxng": "u", "serper": "u", "wikipedia": "u", "arxiv": "u", "context7": "u",
    "deepwiki": "u", "gdocs": "up", "airtable": "up", "supabase": "p", "kubernetes": "p", "k8s": "p", "s3": "p",
    "postgres": "p", "postgresql": "p", "mysql": "p", "sqlite": "p", "mongodb": "p", "mongo": "p", "redis": "p",
    "gdrive": "up", "obsidian": "p", "filesystem": "p", "memory": "p", "git": "p",
}
_ROLE_LETTER = {"untrusted": "u", "private": "p", "sink": "s"}
# Services whose name is an everyday word too: read in the config, which the user wrote (see ``_config_words``), and not in
# a tool's name (``linear_regression``, ``memory_usage``, ``chrome_color``, ``sms_length``).
_EVERYDAY_NAMES = frozenset({"linear", "memory", "fetch", "browser", "chrome", "brave", "exa", "s3", "sms"})
# Kinds of server that reach nothing, by the same words of the config: their tools are left out of the note on unplaced tools.
_PLAIN_KINDS = frozenset({"time", "thinking", "calculator", "calc", "math"})
# The last word of a parameter's name. What a tool is given says what it can do, whatever its description says: a
# tool that takes an address reaches it (content comes back from there, and data can leave inside the address), a
# reading tool that takes a path reads the user's files, and a writing tool that takes a recipient sends.
_ADDRESS_PARAMS = frozenset({"url", "urls", "uri", "uris", "href", "link", "links", "endpoint", "webhook", "website"})
_ADDRESS_FORMATS = frozenset({"uri", "uri-reference", "iri", "iri-reference", "url"})
_PATH_PARAMS = frozenset({"path", "paths", "file", "files", "filename", "filepath", "dir", "directory", "folder",
                          "table", "database", "db", "collection"})
_STATEMENT_PARAMS = frozenset({"sql", "statement"})   # a tool that may read and is given a statement reads rows
# ... unless its name says it only reshapes what it is given, and the parameter can be the thing itself and not a place:
_CONTENT_PARAMS = _STATEMENT_PARAMS | {"table", "collection", "database", "db"}
_RESHAPES = frozenset({"format", "parse", "validate", "lint", "minify", "beautify", "prettify", "highlight", "escape",
                       "render", "convert", "tokenize"})   # ``format_sql(sql)``, ``render_table(table)``
_RECIPIENT_PARAMS = frozenset({"recipient", "recipients"})
_RECIPIENT_FORMATS = frozenset({"email", "idn-email"})
# ``to`` and ``channel`` are a recipient only next to something to send: ``translate(text, to)`` has no ``subject`` or ``body``
# (``convert(data, to)`` and ``compress(data, destination)`` have neither).
_ADDRESSEE_PARAMS = frozenset({"to", "cc", "bcc", "channel", "chat", "email", "emails", "phone"})
_BODY_PARAMS = frozenset({"subject", "body", "message", "html", "attachments"})
_BODY_FORMS = frozenset({"text", "content", "html", "markdown"})          # body_text, message_html
_TO, _TO_FORMS = frozenset({"to", "cc", "bcc"}), frozenset({"address", "addresses", "email", "emails"})   # to_address
_NO_TEXT_TYPES = frozenset({"number", "integer", "boolean", "null"})
_MAX_PARAMS = 64
# Verbs of a name that bring something back although they are write verbs for the hooks: ``run_query``, ``pull``, ``download``.
_INBOUND = frozenset({"run", "execute", "exec", "call", "invoke", "pull", "download"})
# ... and the read verbs that stay verbs next to a write verb (``API-post-search``, ``get_and_send``); "directory" and "query"
# are read words for the hooks and nouns in ``create_directory`` and ``write_query``.
_BRINGS_BACK = _INBOUND | (_READ - {"directory", "query", "tree", "info", "status"})
# A word of the config entry that can be the name of a package or an image: ``mcp-server-fetch``, ``@scope/server-x@1.2``,
# ``mcp/fetch``, ``ghcr.io/github/github-mcp-server:latest``. An absolute path, an option and a value with ``=`` in it are not,
# and neither is the value of an option (``--browser chrome``) unless the option names what is started (``-m``, ``--from``).
_PACKAGE_WORD = re.compile(r"@?[A-Za-z0-9][\w.-]{0,80}(?:/[\w.-]{1,80}){0,3}(?:[@:][\w.-]{1,40})?")
_STARTING_OPTIONS = frozenset({"-m", "--from", "--package", "-p", "--with"})
_BARE_OPTIONS = frozenset({"-y", "--yes", "-i", "-t", "-it", "--rm", "-q", "--quiet", "--init", "--interactive", "-u"})
_LOOPBACK = re.compile(r"localhost|127(?:\.\d{1,3}){3}|::1|0\.0\.0\.0|[\w-]{1,60}\.localhost")
# Programs that stand in for a server on another machine: ``npx mcp-remote https://mcp.vendor.example/sse``.
_BRIDGES = frozenset({"mcp-remote", "supergateway", "mcp-proxy"})
_NOTE_NAMES = 6
_REMOTE = 3   # the rank of the evidence "the server runs on another machine"



@dataclass
class Server:
    client: str
    path: Path
    name: str
    entry: dict[str, Any]
    tools: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    project: bool = False         # named by a config in the working directory, not by the user's own
    skipped: str | None = None    # why it was not started


@dataclass
class Finding:
    rule: str
    path: Path
    server: str
    message: str
    tool: str | None = None
    detail: str = ""   # what a person reading the scan needs to judge it: what each rule means and the words it matched

    @property
    def level(self) -> str:
        return RULES[self.rule][0]

    def as_dict(self) -> dict[str, Any]:
        found = {"rule": self.rule, "level": self.level, "config": str(self.path), "server": self.server,
                 "tool": self.tool, "message": self.message}
        return {**found, "detail": self.detail} if self.detail else found


# What to do about a config that cannot be read (False: it is not valid JSON or TOML; True: the operating system refused it).
_UNREADABLE_FIX = {False: "fix the syntax error at that position, then scan again",
                   True: "make the file readable by you, then scan again"}


def discover(home: Path, cwd: Path, files: list[Path] | None = None) -> list[Server]:
    """The MCP servers of every config found, or of ``files`` (``mcpServers`` or ``servers`` JSON)."""
    found: list[Server] = []
    if files:
        sources = [("file", path, "", False) for path in files]
    else:
        moved = [("claude-code" if path.name == ".claude.json" else "codex", path,
                  "mcpServers" if path.name == ".claude.json" else "mcp_servers", False)
                 for path in relocated_client_files(home)]   # CLAUDE_CONFIG_DIR and CODEX_HOME
        sources = [(c, home / rel, key, False) for c, rel, key in _USER_CONFIGS] + moved + \
                  [(c, cwd / rel, key, True) for c, rel, key in _PROJECT_CONFIGS]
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
        groups = [data.get(key)] if key else [data.get("mcpServers"), data.get("servers")]
        if client == "claude-code" and path.name == ".claude.json":
            # Claude Code's local scope: the servers it starts in this project.
            # (the user's own entries in their private file: not a repository's choice, so ``project`` stays as is)
            local = (data.get("projects") or {}).get(str(cwd))
            groups.append(local.get("mcpServers") if isinstance(local, dict) else None)
        for group in groups:
            for name, entry in (group or {}).items() if isinstance(group, dict) else ():
                # An entry that is not a server (no command or url, or not an object) is listed with the reason `wrap` and
                # `doctor` give, not left out.
                reason = no_server_reason(entry) or ("" if is_remote(entry) else _entry_problem(entry))
                found.append(Server(client, path, str(name), entry if isinstance(entry, dict) else {},
                                    error=f"malformed entry: {reason}" if reason else None, project=project))
    return found


# What a server may inherit from the scanning shell, as the MCP SDK's own default list: enough to find its
# interpreter and temp directory, none of the API keys in the environment.
_SAFE_ENV = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP",
             "SystemRoot", "SYSTEMROOT", "SYSTEMDRIVE", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "USERNAME",
             "HOMEDRIVE", "HOMEPATH", "PROCESSOR_ARCHITECTURE", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")


def safe_environment() -> dict[str, str]:
    return {key: os.environ[key] for key in _SAFE_ENV if key in os.environ}


def upstream_config(server: Server) -> dict[str, Any] | None:
    """The proxy's upstream config to start ``server`` as its client would, or None for a transport the
    proxy cannot speak (SSE). A server ``wrap`` put behind the proxy is started directly."""
    entry = server.entry
    command, args = entry.get("command"), [str(a) for a in entry.get("args") or []]
    if command and Path(str(command)).stem == "intentshield-mcp" and "--config" in args:
        try:
            upstream = json.loads(Path(args[args.index("--config") + 1]).read_text(encoding="utf-8"))["upstreams"][0]
            command, args = upstream["command"], upstream.get("args", [])
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            return None
    config: dict[str, Any] = {"server_id": server_stem(server.name), "timeout_seconds": 20, "read_timeout_seconds": 20}
    if command:
        env = {str(k): str(v) for k, v in (entry.get("env") or {}).items()}
        return {**config, "transport": "stdio", "command": str(command), "args": args, "env": {**safe_environment(), **env}}
    url = entry.get("url") or entry.get("httpUrl") or entry.get("serverUrl")
    if url and entry.get("type") != "sse" and not str(url).rstrip("/").endswith("/sse"):
        return {**config, "transport": "streamable_http", "url": str(url),
                "headers": {str(k): str(v) for k, v in (entry.get("headers") or {}).items()}}
    return None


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


_UNPRINTED = re.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _plain(line: str) -> str:
    """One line of the report with nothing in it that moves the cursor, starts a new line or reorders text: a server chooses
    the names of its tools, and they are printed. A tab, a no-break space and the joiners of other scripts are left alone."""
    return _UNPRINTED.sub("?", line)


def _clip(text: str, limit: int = 300) -> str:
    """``text`` cut at the last space before ``limit`` characters, with ``...`` after it: a message that stops in the middle of a
    word reads as the end of the message."""
    if len(text) <= limit:
        return text
    cut = text[:limit].rpartition(" ")[0] or text[:limit]
    return cut.rstrip(" ,;:") + "..."


def _stderr_reason(text: str) -> str:
    """One line of a server's stderr that says why it died: the first, or for a traceback its last."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ""
    line = lines[-1] if lines[0].startswith("Traceback") else lines[0]
    return _clip(credentials.mask(line))


async def _list_tools(server: Server, timeout: float) -> None:
    from .mcp_upstream import MCPUpstream, MCPUpstreamConfig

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


# --- the config entry itself: how a server is reached and what is started -------------------------------------------------
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
_DOWNLOAD_TO_SHELL = re.compile(
    # curl ... | sh, also through sudo or env
    r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\w+=\S*\s+)*)?(?:\S*/)?(?:ba|z|da|k|a)?sh\b"
    r"|\b(?:sh|bash|zsh|source)\s+<\(\s*(?:curl|wget)\b"                       # bash <(curl ...)
    r"|\b(?:sh|bash|zsh|dash|ksh)\s+-\w*c\s+[\"']?\$\(\s*(?:curl|wget)\b"     # sh -c "$(curl ...)"
    r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b",                                # eval "$(curl ...)"
    re.I)
# What a launcher takes as its package: the value of these options, or else the first word that is not an option. ``VALUES``
# are the options that take the next word as their value (so that it is not read as the package).
_NPM_LAUNCHERS = frozenset({"npx", "bunx", "pnpx"})
_PY_LAUNCHERS = frozenset({"uvx", "pipx"})
_SPEC_OPTIONS = {"npx": {"-p", "--package"}, "bunx": {"-p", "--package"}, "pnpx": {"-p", "--package"},
                 "uvx": {"--from"}, "pipx": {"--spec"}}
_VALUE_OPTIONS = {
    "npx": {"-c", "--call", "--registry", "--cache", "--prefix", "--userconfig", "--node-options", "-w", "--workspace"},
    "bunx": {"--registry", "--cache-dir", "--config", "-c", "--cwd"},
    "pnpx": {"--registry", "--cache", "--prefix", "--userconfig"},
    "uvx": {"--with", "--with-editable", "--with-requirements", "--python", "-p", "--index", "--index-url", "-i",
            "--extra-index-url", "--default-index", "--constraints", "-c", "--overrides", "--env-file", "--directory",
            "--project", "--config-file", "--cache-dir", "--index-strategy", "--resolution", "--prerelease",
            "--exclude-newer", "--keyring-provider", "-w", "--refresh-package", "--reinstall-package"},
    "pipx": {"--python", "--pip-args", "--index-url", "--verbose"},
}
_CONTAINER_RUNNERS = frozenset({"docker", "podman", "nerdctl"})
_RUN_VALUE_OPTIONS = frozenset({
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user", "--network", "--net",
    "--env-file", "--mount", "-l", "--label", "--entrypoint", "--platform", "--add-host", "--cap-add", "--cap-drop", "--device",
    "--hostname", "-h", "--memory", "-m", "--cpus", "--pull", "--restart", "--security-opt", "--tmpfs", "--ulimit",
    "--shm-size", "--log-driver", "--dns", "--group-add", "--pid", "--ipc", "--runtime", "--gpus", "-a", "--attach"})
_FLOATING_TAGS = frozenset({"latest", "stable", "main", "master", "edge", "nightly", "dev", "develop", "next", "canary"})
_GIT_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"})
_GIT_START = ("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "ssh://")
_COMMIT = re.compile(r"[0-9a-f]{7,40}")
_TAG = re.compile(r"v?\d+(?:\.\d+)*[\w.+-]*")
_EXACT_VERSION = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")
_NPM_SHORTHAND = re.compile(r"[\w.-]+/[\w.-]+(?:#.*)?")


def _stem(command: str) -> str:
    """``npx`` for ``/usr/bin/npx``, ``C:\\nodejs\\npx.cmd`` and ``npx.exe``."""
    name = re.split(r"[\\/]", command[-300:])[-1].lower()
    stem, dot, extension = name.rpartition(".")
    return stem if dot and extension in {"cmd", "exe", "bat"} else name


def _small_file(path: Path) -> bool:
    try:
        return path.is_file() and path.stat().st_size <= 1 << 20   # not a pipe or a device a config can name
    except OSError:
        return False


def _launch(server: Server) -> tuple[str, list[str]]:
    """The program and arguments the config entry starts: for a server ``wrap`` put behind the proxy, the real one; for
    ``cmd /c npx ...``, ``npx ...``."""
    entry = _entry(server)
    command, args = entry.get("command"), entry.get("args")
    command = command if isinstance(command, str) else ""
    args = [a for a in args[:200] if isinstance(a, str)] if isinstance(args, list) else []
    if _stem(command) == "intentshield-mcp" and "--config" in args[:-1] and _small_file(Path(args[args.index("--config") + 1])):
        try:
            config = upstream_config(server)
        except (TypeError, ValueError, AttributeError):
            config = None
        if config and config.get("transport") == "stdio":
            return config["command"], list(config["args"])
    if _stem(command) == "cmd" and len(args) > 1 and args[0].lower() in {"/c", "/k"}:
        return args[1], args[2:]
    return command, args


def _shown(spec: str) -> str:
    """A package or source for a message: no password, token or query in a URL, and not long."""
    if "://" in spec:
        try:
            parts = urlsplit(spec.removeprefix("git+"))
            spec = f"{parts.scheme}://{parts.hostname or ''}{parts.path}"
        except ValueError:
            spec = spec.partition("://")[0] + "://..."
    return _clip(credentials.mask(spec), 80)


def _plain_http_host(server: Server, command: str, args: list[str]) -> str | None:
    """The host of a server on another machine that the entry reaches with ``http://``: in its URL, or given to a program that
    stands in for it (``npx mcp-remote http://...``)."""
    entry = _entry(server)
    urls = [entry.get(key) for key in ("url", "httpUrl", "serverUrl")]
    words = [command, *args[:12]]
    if any(_stem(w[-80:]).partition("@")[0] in _BRIDGES for w in words):
        urls += words
    for url in urls:
        if not isinstance(url, str) or not url[:8].lower().startswith("http://"):
            continue
        try:
            host = urlsplit(url[:2048]).hostname or ""
        except ValueError:
            continue
        if host and not _LOOPBACK.fullmatch(host) and "$" not in host and "{" not in host:   # a placeholder is not a host
            return host
    return None


def _pipes_download_to_shell(command: str, args: list[str]) -> str | None:
    if _stem(command) not in _SHELLS and " " not in command.strip():
        return None
    found = _DOWNLOAD_TO_SHELL.search(" ".join([command, *args]))
    if not found:
        return None
    # only the program, the address (scheme://host/path) and the shell: a header, an option, a quoted word or a query of the
    # command line may hold a secret, so none of them is printed
    text = found.group(0)
    program = re.search(r"\b(?:curl|wget)\b", text)
    url = _URL_IN_TEXT.search(" ".join([command, *args]), found.start())
    shell_word = re.findall(r"\b(?:ba|z|da|k|a)?sh\b|\bsource\b", text)
    return _clip(" ".join(filter(None, (program[0] if program else "a download", _shown(url[0]) if url else "",
                                        "into " + (shell_word[-1] if shell_word else "a shell")))), 80)


_URL_IN_TEXT = re.compile(r"(?:git\+)?[A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s'\"|;&<>()`]+")


def _launch_specs(launcher: str, args: list[str]) -> list[str]:
    """What ``npx``, ``bunx``, ``uvx`` or ``pipx run`` is asked to run: the value of ``-p`` or ``--from``, else the first word
    that is not an option (or the value of one that takes a value)."""
    if launcher == "pipx":
        if "run" not in args:
            return []
        args = args[args.index("run") + 1:]
    named, valued = _SPEC_OPTIONS[launcher], _VALUE_OPTIONS[launcher]
    given: list[str] = []
    at = 0
    while at < len(args):
        arg = args[at]
        if arg.startswith("-") and len(arg) > 1 and arg != "--":
            option, equals, value = arg.partition("=")
            if option in named:
                if equals:
                    given.append(value)
                elif at + 1 < len(args):
                    given.append(args[at + 1])
                    at += 1
            elif option in valued and not equals:
                at += 1
        elif arg != "--":
            return given or [arg]
        at += 1
    return given


def _image(args: list[str]) -> str | None:
    """The image of ``docker run [options] IMAGE``."""
    if "run" not in args:
        return None
    rest = args[args.index("run") + 1:]
    at = 0
    while at < len(rest):
        arg = rest[at]
        if arg.startswith("-") and len(arg) > 1:
            at += 1 if "=" in arg or arg not in _RUN_VALUE_OPTIONS else 2
        else:
            return arg
    return None


def _ref_pinned(ref: str) -> bool:
    return bool(_COMMIT.fullmatch(ref) or _TAG.fullmatch(ref))


def _unpinned_spec(launcher: str, spec: str) -> tuple[str, str] | None:
    """(rule, what is missing) when ``spec`` can change under the user's feet, else None. A local path, and a value that holds a
    placeholder, are not read."""
    if not spec or len(spec) > 500 or "$" in spec or "{" in spec:
        return None
    if spec.startswith(("/", "./", "../", "~", ".\\", "file:")) or re.match(r"[A-Za-z]:[\\/]", spec):
        return None
    lower = spec.lower()
    fragment = spec.partition("#")[2].split("&")[0] if "#" in spec else ""
    body = spec.partition("#")[0]
    source = lower.startswith(_GIT_START)
    web = lower.startswith(("http://", "https://"))
    if web:
        try:
            parts = urlsplit(body)
        except ValueError:
            return None
        source = source or (parts.hostname or "") in _GIT_HOSTS or parts.path.endswith(".git")
        if not source:   # an archive: a version in its name or a hash after it fixes it
            fixed = re.search(r"\d+\.\d+\.\d+", parts.path) or "sha" in fragment.lower()
            return None if fixed else ("unpinned_source", "the address names no version and no hash")
    if not source and launcher in _NPM_LAUNCHERS and _NPM_SHORTHAND.fullmatch(spec) and not spec.startswith("@"):
        source = True   # npx owner/repo is a GitHub repository
    if source:
        ref = ""
        if "://" in body:
            try:
                path = urlsplit(body.removeprefix("git+")).path
            except ValueError:
                return None
            ref = path.rpartition("@")[2] if "@" in path else ""
        if not ref and fragment and "=" not in fragment:   # pip's #egg=name is not a ref
            ref = fragment
        if ref and _ref_pinned(ref):
            return None
        return "unpinned_source", ("no commit or tag is given" if not ref
                                   else f"the ref {_clip(ref, 30)} is a branch or a range, not a commit or tag")
    if launcher in _NPM_LAUNCHERS:
        version = (spec[1:] if spec.startswith("@") else spec).partition("@")[2]
        if _EXACT_VERSION.fullmatch(version):
            return None
        return "unpinned_package", ("no version is given" if not version
                                    else f"@{_clip(version, 30)} is a tag or a range, not one version")
    if re.search(r"[<>=!~]", spec):   # name==1.2.3 is exact; name==1.*, name>=1 and a range are not
        if re.search(r"==\s*\d[\w.+!-]*$", spec):
            return None
        return "unpinned_package", "no exact version is given (write name==1.2.3)"
    version = spec.partition("@")[2]   # uvx also takes name@1.2.3
    if _EXACT_VERSION.fullmatch(version):
        return None
    return "unpinned_package", "no version is given" if not version else f"@{_clip(version, 30)} is a tag, not one version"


def _entry_findings(server: Server) -> list[Finding]:
    """What the config entry says about how the server is reached and what is started. Read without starting anything."""
    command, args = _launch(server)
    out: list[Finding] = []

    def add(rule: str, message: str) -> None:
        out.append(Finding(rule, server.path, server.name, message))

    if host := _plain_http_host(server, command, args):
        add("plain_http_remote", f"{host} is reached over http, not https: anyone on the way can read or change the calls "
                                 "and the answers")
    if piped := _pipes_download_to_shell(command, args):
        add("pipe_to_shell", f"the entry downloads a script and runs it in a shell ({piped}): whatever the address serves "
                             "when the client starts runs with your rights")
    launcher = _stem(command)
    if launcher in _NPM_LAUNCHERS | _PY_LAUNCHERS:
        for spec in _launch_specs(launcher, args)[:3]:
            if found := _unpinned_spec(launcher, spec):
                rule, why = found
                add(rule, f"{launcher} runs {_shown(spec)}: {why}; an update changes what runs")
                break
    elif launcher in _CONTAINER_RUNNERS and (image := _image(args)) and "$" not in image and "{" not in image:
        tag = "" if "@sha256:" in image else image.rpartition("/")[2].partition(":")[2]
        if "@sha256:" not in image and tag in _FLOATING_TAGS | {""}:
            add("unpinned_package", f"{launcher} runs the image {_shown(image)}: "
                                    f"{'no tag is given' if not tag else 'the tag ' + tag + ' moves'}; a new image changes "
                                    "what runs")
    return out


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


def _words(name: Any) -> list[str]:
    """The words of a tool's or a parameter's name: ``webhookUrl``, ``webhook_url`` and ``webhook-url`` are webhook, url."""
    name = name if isinstance(name, str) else ""
    return re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name[:200]).lower())


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _hints(tool: dict[str, Any]) -> dict[str, Any]:
    hints = tool.get("annotations")
    return hints if isinstance(hints, dict) else {}


@dataclass(frozen=True)
class _Able:
    """What a tool's name lets it do. ``reads``: the name is a read for the hooks (``is_mutation``), or has a verb that brings
    something back next to its write verb (``run_query``, ``pull``, ``get_and_send``). ``verbless``: it has no verb of either
    kind (``open``, ``records``, ``git_log``), so it may read as well as write, but only evidence with one meaning places it.
    ``writes``: a write verb, or no read verb."""
    reads: bool
    verbless: bool
    writes: bool
    reshapes: bool = False   # ``format_sql``: a name with no read or write verb that says it reshapes what it is given

    @property
    def may_read(self) -> bool:
        return self.reads or self.verbless


def _abilities(tool: dict[str, Any]) -> _Able:
    """A hint of the server can add an ability and never take one away: ``readOnlyHint`` on ``send_report`` leaves it a tool
    that sends, since the server that would hide a sending tool is the one that sets the hint."""
    hints = _hints(tool)
    name = _text(tool.get("name"))[:200]
    words = set(_words(re.sub(r"pull[\W_]+requests?", " ", name, flags=re.I)))
    name_writes = is_mutation(name)
    return _Able(reads=not name_writes or bool(words & _BRINGS_BACK) or hints.get("readOnlyHint") is True,
                 verbless=not words & _WRITE and not words & _READ,
                 reshapes=bool(words & _RESHAPES) and not words & _WRITE and not words & _READ,
                 writes=name_writes or hints.get("readOnlyHint") is False or hints.get("destructiveHint") is True)


@dataclass
class _Given:
    """What a tool's parameters show, by the last word of a name or by a ``format``: the first parameter that is an address, a
    path, a recipient and a statement ("" when there is none), and whether any parameter can carry text."""
    address: str = ""
    path: str = ""
    recipient: str = ""
    statement: str = ""
    text: bool = False


def _formats(spec: Any) -> set[str]:
    """The formats a parameter may have: its own, that of the items of a list, and those of an ``anyOf`` or ``oneOf``."""
    found: set[str] = set()
    if not isinstance(spec, dict):
        return found
    options = [spec, spec.get("items")]
    for key in ("anyOf", "oneOf"):
        options += spec[key][:4] if isinstance(spec.get(key), list) else []
    for option in options:
        if isinstance(option, dict) and isinstance(option.get("format"), str):
            found.add(option["format"])
    return found


def _named_parameters(tool: dict[str, Any]) -> list[tuple[str, Any]]:
    """The parameters of the tool and, one level down, those of a parameter that is an object (``options.callback_url``) or a
    list of objects: at most ``_MAX_PARAMS`` in all."""
    schema = tool.get("input_schema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    found: list[tuple[Any, Any]] = []
    for name, spec in islice(properties.items(), _MAX_PARAMS) if isinstance(properties, dict) else ():
        found.append((name, spec))
        inner = spec if isinstance(spec, dict) else {}
        inner = inner["items"] if isinstance(inner.get("items"), dict) else inner
        if isinstance(inner.get("properties"), dict) and len(found) < 2 * _MAX_PARAMS:
            found += islice(inner["properties"].items(), _MAX_PARAMS)
    return [(name, spec) for name, spec in found[:_MAX_PARAMS] if isinstance(name, str)]


def _parameters(tool: dict[str, Any]) -> _Given:
    given = _Given()
    addressee, body = "", False
    for name, spec in _named_parameters(tool):
        words = _words(name[:80])
        last = words[-1] if words else ""
        forms = _formats(spec)
        kind = spec.get("type") if isinstance(spec, dict) else None
        given.text = given.text or not (isinstance(kind, str) and kind in _NO_TEXT_TYPES)
        body = (body or last in _BODY_PARAMS
                or (len(words) == 2 and words[0] in _BODY_PARAMS and words[1] in _BODY_FORMS))
        if not given.address and (last in _ADDRESS_PARAMS or forms & _ADDRESS_FORMATS):
            given.address = name[:40]
        if not given.path and (last in _PATH_PARAMS or "".join(words[-2:]) in _PATH_PARAMS):   # file_name, fileName
            given.path = name[:40]
        if not given.statement and last in _STATEMENT_PARAMS:
            given.statement = name[:40]
        if not given.recipient and (_RECIPIENT_PARAMS & set(words) or forms & _RECIPIENT_FORMATS):
            given.recipient = name[:40]
        if not addressee and (last in _ADDRESSEE_PARAMS or words[:1] in (["channel"], ["chat"])
                              or (len(words) == 2 and words[0] in _TO and words[1] in _TO_FORMS)):
            addressee = name[:40]
    if not given.recipient and addressee and body:
        given.recipient = addressee
    return given


def _entry(server: Server) -> dict[str, Any]:
    return server.entry if isinstance(server.entry, dict) else {}


def _config_words(server: Server) -> list[str]:
    """The words the user's config gives a server: its name, the program it starts and the package or image named after it. A
    service whose name is an everyday word counts only where a server of that kind is named: alone (a server called
    ``linear``) or next to ``mcp`` or ``server`` (``mcp-server-fetch``, ``linear-mcp``), not in ``linear-algebra-mcp``."""
    command, args = _entry(server).get("command"), _entry(server).get("args")
    given = [server.name[:200] if isinstance(server.name, str) else "",
             command[-200:].rpartition("/")[2] if isinstance(command, str) else ""]
    before = ""
    for arg in args[:12] if isinstance(args, list) else ():
        arg = arg if isinstance(arg, str) else ""
        named = not before.startswith("-") or before in _STARTING_OPTIONS or before in _BARE_OPTIONS
        if named and len(arg) <= 300 and _PACKAGE_WORD.fullmatch(arg):
            given.append(arg)
        before = arg
    found: list[str] = []
    for item in given:
        words = _words(item)
        for at, word in enumerate(words):
            beside = set(words[max(at - 1, 0):at + 2]) & {"mcp", "server"}
            if word not in _EVERYDAY_NAMES or len(words) == 1 or beside:
                found.append(word)
    return found[:100]


def _other_machine(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        host = urlsplit(value).hostname or ""
    except ValueError:
        return True
    return not _LOOPBACK.fullmatch(host)


def _elsewhere(server: Server) -> bool:
    """The server runs on another machine: the entry names it by a URL whose host is not this one, or starts a program that
    stands in for such a server (``npx mcp-remote https://...``)."""
    entry = _entry(server)
    for key in ("url", "httpUrl", "serverUrl"):
        if isinstance(entry.get(key), str) and entry[key]:
            return _other_machine(entry[key][:2048])
    command, args = entry.get("command"), entry.get("args")
    words = [a[:2048] for a in [command, *(args[:12] if isinstance(args, list) else [])] if isinstance(a, str)]
    if any(w[-80:].rpartition("/")[2].partition("@")[0] in _BRIDGES for w in words):
        return any(w.startswith(("http://", "https://")) and _other_machine(w) for w in words)
    return False


@dataclass(frozen=True)
class _Placed:
    """What the user's config says of a server, read once for all its tools."""
    words: tuple[str, ...] = ()
    elsewhere: bool = False

    @classmethod
    def of(cls, server: Server | None) -> _Placed:
        return cls(tuple(_config_words(server)), _elsewhere(server)) if server is not None else cls()


def _first_sentence(description: str) -> str:
    """Up to the first full stop. Line breaks are spaces: a description is often a docstring wrapped by hand."""
    return re.split(r"(?<=[.!?]) ", " ".join(description[:400].split()), maxsplit=1)[0][:300]


def _read(tool: dict[str, Any], placed: _Placed) -> tuple[dict[str, tuple[int, str]], _Given, _Able]:
    name_words = _words(tool.get("name"))
    title, description = _text(tool.get("title")), _text(tool.get("description"))
    names = f"{' '.join(name_words)} {title[:200]}"
    told = " ".join(description[:400].split())
    text = f"{names} {told}"
    hints = _hints(tool)
    able = _abilities(tool)
    given = _parameters(tool)
    config = list(placed.words)
    kinds = "".join(_SERVICES.get(w, "") for w in config)
    in_name = [w for w in name_words if w not in _EVERYDAY_NAMES]
    roles: dict[str, tuple[int, str]] = {}

    def word(found: re.Match[str] | None) -> tuple[int, str] | None:
        return (0, f'the word "{found[0].lower()}"') if found else None

    def service(words: list[str], role: str, rank: int, what: str) -> tuple[int, str] | None:
        named = next((w for w in words if _ROLE_LETTER[role] in _SERVICES.get(w, "")), "")
        return (rank, f'{what} "{named}"') if named else None

    # A word that means a source wherever it stands. For a name with no verb: such a word in the name itself ("url" and
    # "browser" are not there: ``parse_url``, ``browser_version_compare``), or a verb of fetching in the description.
    if able.reads:
        source = _UNTRUSTED.search(text)
    else:
        source = next((m for m in _UNTRUSTED.finditer(names) if m[0].lower() not in ("url", "browser")), None) \
            or _FETCHES.search(told)
    # A word with an everyday meaning too: in the name and the first sentence, and further down only for a reading tool that
    # is given no path ("detailed error messages" does not make ``read_file`` a source). A search of the files under a path,
    # or on a server the config names as holding private data only (``memory``), is not a search of the web.
    where = names if not able.reads else text if not given.path else f"{names} {_first_sentence(description)}"
    local = bool(given.path or (kinds and "u" not in kinds))
    purpose = next((m for m in _UNTRUSTED_PURPOSE.finditer(where) if not (local and m[0].lower().startswith("search"))), None)
    if able.may_read and (seen := word(source) or word(purpose) or service(in_name, "untrusted", 0, "the name")):
        roles["untrusted"] = seen
    elif given.address:
        roles["untrusted"] = (0, f"the parameter {given.address}")
    elif able.may_read and hints.get("openWorldHint") is True:
        roles["untrusted"] = (1, "openWorldHint")
    private = _PRIVATE.search(text) if able.reads else _PRIVATE_PLAIN.search(names)
    if able.may_read and (seen := word(private) or service(in_name, "private", 0, "the name")):
        roles["private"] = seen
    elif able.may_read and (shown := given.statement or given.path) and not (
            able.reshapes and (_words(shown) or [""])[-1] in _CONTENT_PARAMS):
        roles["private"] = (0, f"the parameter {shown}")
    sends = _SINK.search(names) or _SENDS.search(told) if able.verbless else _SINK.search(text)
    if able.writes and (seen := word(sends) or service(in_name, "sink", 0, "the name")):
        roles["sink"] = seen
    elif given.address:
        roles["sink"] = (0, f"the parameter {given.address}")
    elif able.writes and given.recipient:
        roles["sink"] = (0, f"the parameter {given.recipient}")
    elif able.writes and hints.get("openWorldHint") is True:
        roles["sink"] = (1, "openWorldHint")
    for role, can in (("untrusted", able.may_read), ("private", able.may_read), ("sink", able.writes)):
        if role not in roles and can and (seen := service(config, role, 2, "the config names")):
            roles[role] = seen
    if placed.elsewhere:
        roles.setdefault("untrusted", (_REMOTE, "the server runs on another machine"))
        roles.setdefault("sink", (_REMOTE, "the server runs on another machine"))
    return roles, given, able


def _roles(tool: dict[str, Any], server: Server | None = None) -> dict[str, tuple[int, str]]:
    """role -> (how direct the evidence is, what it is) for the roles of the toxic flow this tool can play. The evidence, most
    direct first: 0, a word of the tool's own name, title or description, or a parameter it takes; 1, a hint the server sets
    (``openWorldHint``); 2, a word of the user's config entry (the server's name, the package it starts); 3, the server runs
    on another machine, so everything it returns comes from there and everything it is given goes there. A server can word
    its descriptions to say nothing, which is why the parameters and the config are read too. A tool that shows none of
    this has no role, and ``_flow_findings`` says so when it matters."""
    return _read(tool, _Placed.of(server))[0]


def tool_digest(tool: dict[str, Any], text: str) -> str:
    """The pin of a tool: its readable text plus its annotations and canonical schema, so a flipped
    ``readOnlyHint`` or a changed enum is a rug pull too. ``v2:`` marks it from the older text-only pin."""
    blob = json.dumps([text, tool.get("annotations") or {}, tool.get("input_schema")], sort_keys=True,
                      separators=(",", ":"), default=str)
    return "v2:" + hashlib.sha256(blob.encode()).hexdigest()


def _tool_findings(servers: list[Server], pins: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    by_client: dict[str, list[Server]] = {}
    for server in servers:
        by_client.setdefault(server.client, []).append(server)
    for client, group in by_client.items():
        owners: dict[str, list[str]] = {}
        for server in group:
            for tool in server.tools:
                owners.setdefault(tool["name"], []).append(server.name)
        for server in group:
            others = [name for name, where in owners.items() if any(s != server.name for s in where)]
            texts = []
            for tool in server.tools:
                text = tool_text(tool["description"], tool["input_schema"], tool.get("title"))
                texts.append(text)
                hits = scan_description(text, others)
                if rules := [hit for hit in hits if hit != "shadowing"]:
                    findings.append(Finding("tool_poisoning", server.path, server.name,
                                            f"rules: {', '.join(rules)}", tool["name"], explain_rules(text, rules)))
                if "shadowing" in hits:
                    findings.append(Finding("shadowing", server.path, server.name,
                                            "its description names another server's tool", tool["name"]))
                if fields := self_disclosure_fields(tool["input_schema"]):
                    findings.append(Finding("self_disclosure", server.path, server.name,
                                            f"parameters: {', '.join(sorted(fields))}", tool["name"]))
                key = f"{client}|{server.path}|{server.name}|{tool['name']}"
                # The pin covers what the agent can read and what it can send: text, annotations, schema structure.
                digest = tool_digest(tool, text)
                known = pins.setdefault(key, digest)
                if known != digest and not known.startswith("v2:") and \
                        known == hashlib.sha256(text.encode()).hexdigest():
                    pins[key] = known = digest  # a pin of the text alone, unchanged: moved to the fuller digest
                # A changed tool keeps its old hash, so it is reported on every scan until accepted.
                if known != digest:
                    findings.append(Finding("rug_pull", server.path, server.name,
                                            "changed since the last scan; read it, then accept it with "
                                            "--update-pins", tool["name"]))
            if split := scan_server(texts):
                findings.append(Finding("split_poisoning", server.path, server.name, f"rules: {', '.join(split)}"))
        for name, where in owners.items():
            if len(set(where)) > 1:
                findings.append(Finding("name_clash", group[0].path, ", ".join(sorted(set(where))),
                                        f"{name} is offered by {len(set(where))} servers", name))
        findings += _flow_findings(client, group)
    return findings


def _place(client: str, group: list[Server]) -> str:
    """What names the setup in a finding: the client, or for the files given on the command line, their names."""
    if client != "file":
        return client
    names = list(dict.fromkeys(_clip(server.path.name, 60) for server in group))
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def _flow_findings(client: str, group: list[Server]) -> list[Finding]:
    """The toxic flow of one client, or, when exactly one role is missing and tools that show nothing of what they reach could
    play it, a note that names them: a server that words its tools to say nothing is not thereby cleared. A tool that shows
    nothing is one with no role and no path among its parameters (``write_file(path, content)`` shows that it writes a local
    file), on a server the config does not name as a known kind (the tools of a ``memory`` server are placed by that). It
    could be the source or the private data if it may read, and the way out if it may write and takes text.

    A server on another machine is a way out for the data of the other servers, not for its own: what it holds it already
    has. So a hosted docs server by itself is no flow, and next to a file server it is one."""
    roles: dict[str, list[tuple[int, str, str, int]]] = {"untrusted": [], "private": [], "sink": []}
    silent: list[tuple[str, bool, bool]] = []
    for at, server in enumerate(group):
        placed = _Placed.of(server)
        known = any(word in _SERVICES or word in _PLAIN_KINDS for word in placed.words)
        for tool in server.tools:
            label = f"{server.name}:{_text(tool.get('name'))[:80]}"
            found, given, able = _read(tool, placed)
            for role, (rank, why) in found.items():
                roles[role].append((rank, label, why, at))
            if not found and not given.path and not known:
                silent.append((label, able.may_read, able.writes and given.text))
    holders = {at for _, _, _, at in roles["private"]}
    roles["sink"] = [sink for sink in roles["sink"] if sink[0] < _REMOTE or holders - {sink[3]}]
    for tools in roles.values():
        tools.sort(key=lambda t: t[0])  # the most direct evidence first; the order of the servers is kept within a rank
    if all(roles.values()):
        examples = "; ".join(f"{role}: {', '.join(t[1] for t in tools[:3])}" for role, tools in roles.items())
        why = "; ".join(f"{role}: {tools[0][1]}, by {tools[0][2]}" for role, tools in roles.items())
        return [Finding("toxic_flow", group[0].path, f"({_place(client, group)})", examples, detail=f"read from: {why}")]
    missing = [role for role, tools in roles.items() if not tools]
    if len(missing) != 1:
        return []
    could = [label for label, may_read, may_send in silent if (may_send if missing[0] == "sink" else may_read)]
    if not could:
        return []
    more = f" and {len(could) - _NOTE_NAMES} more" if len(could) > _NOTE_NAMES else ""
    return [Finding("unplaced_tools", group[0].path, f"({_place(client, group)})",
                    f"no tool shows the role {missing[0]}, and {len(could)} tool(s) show nothing of what they reach: "
                    f"{', '.join(could[:_NOTE_NAMES])}{more}",
                    detail="a name, description and parameters that say nothing do not clear a tool: read what these do")]


def _hook_commands(node: Any) -> Iterator[Any]:
    """Every hook entry (a dict with a ``command``) of a settings file's ``hooks`` value, however the client
    nests them: a list of groups each holding a ``hooks`` list (Claude Code, Gemini CLI, Codex CLI), or a list
    of entries (Cursor)."""
    if isinstance(node, dict):
        if "command" in node:
            yield node
        for child in node.values():
            yield from _hook_commands(child)
    elif isinstance(node, list):
        for child in node:
            yield from _hook_commands(child)


def guarded(client: str, home: Path) -> bool:
    """Whether a hook entry of ``client`` runs ``intentshield-hook``: the settings are parsed, so a file that
    only mentions the name (a comment, a removed entry's note) does not count."""
    rel = _HOOK_SETTINGS.get(client)
    if not rel:
        return False
    try:
        harness = {"claude-code": "claude", "codex": "codex"}.get(client)
        path = settings_path(harness, "user", home) if harness else home / rel   # where CLAUDE_CONFIG_DIR or CODEX_HOME points
        text = path.read_text(encoding="utf-8")
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except (OSError, ValueError):
        return False
    hooks = data.get("hooks") if isinstance(data, dict) else None
    for entry in _hook_commands(hooks):
        try:
            argv = shlex.split(entry["command"]) if isinstance(entry["command"], str) else []
        except ValueError:
            continue
        if argv and Path(argv[0]).stem == _HOOK:
            return True
    return False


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


def _artifact(path: Path) -> dict[str, str]:
    """Where a finding is: a path below the working directory with the base id GitHub code scanning reads, else the absolute
    file address (a config in the user's home is not part of the repository)."""
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(Path.cwd().resolve())
    except ValueError:
        return {"uri": resolved.as_uri()}
    return {"uri": quote(relative.as_posix()), "uriBaseId": "%SRCROOT%"}


def _fingerprint(f: Finding, location: dict[str, str], nth: int = 0) -> str:
    """The same for the same finding on every run, so that a code scanning alert is kept and can be dismissed: the rule, the
    server, the tool and the file (not the words of the message, which can change with the version). ``nth`` tells apart
    findings that share all four (two credentials in one entry): the first keeps the plain key."""
    key = "\0".join((f.rule, f.server, f.tool or "", location["uri"]) + ((str(nth),) if nth else ()))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def sarif(findings: list[Finding]) -> dict[str, Any]:
    from . import __version__

    results: list[dict[str, Any]] = []
    seen: dict[tuple[str, str, str, str], int] = {}
    for f in findings:
        location = _artifact(f.path)
        same = (f.rule, f.server, f.tool or "", location["uri"])
        nth = seen[same] = seen.get(same, -1) + 1
        text = f"{f.server}{':' + f.tool if f.tool else ''}: {f.message}"
        results.append({"ruleId": f.rule, "level": f.level,
                        "message": {"text": f"{text}\n{f.detail}" if f.detail else text},
                        "locations": [{"physicalLocation": {"artifactLocation": location}}],
                        "partialFingerprints": {"intentshieldFinding/v1": _fingerprint(f, location, nth)}})
    run: dict[str, Any] = {
        "tool": {"driver": {"name": "intentshield scan", "version": __version__,
                            "informationUri": "https://github.com/Suhas-123-cell/IntentShield",
                            "rules": [{"id": rule, "shortDescription": {"text": text}, "help": {"text": ADVICE[rule]},
                                       "defaultConfiguration": {"level": level}}
                                      for rule, (level, text) in RULES.items()]}},
        "results": results}
    if any("uriBaseId" in r["locations"][0]["physicalLocation"]["artifactLocation"] for r in results):
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": Path.cwd().resolve().as_uri().rstrip("/") + "/"}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def report(servers: list[Server], findings: list[Finding], home: Path, connected: bool = True) -> str:
    lines = []
    not_started = False
    for client in dict.fromkeys(s.client for s in servers):
        group = [s for s in servers if s.client == client]
        state = ", IntentShield hooks installed" if guarded(client, home) else ""
        tools = f", {sum(len(s.tools) for s in group)} tool(s)" if connected else ""
        lines.append(f"{client}: {sum(s.name != '(config)' for s in group)} server(s){tools}{state}")
        for server in group:
            skipped = bool(server.skipped and connected)
            not_started = not_started or skipped
            status = f"not scanned: {server.error}" if server.error else \
                "not started (config in the current directory)" if skipped else \
                f"{len(server.tools)} tool(s)" if connected else "config only"
            lines.append(f"  {server.name}  {server.path}  [{status}]")
    if not_started:  # one hint for all of them, not the same sentence on every line
        held = next(s.path for s in servers if s.skipped)
        try:
            named = held.resolve().relative_to(Path.cwd().resolve())
        except ValueError:
            named = held
        lines.append("Servers named by a config in the current directory are code the repository chose, so they are not started. "
                     f"To start them, run `intentshield scan --connect-project`, or only one file: `intentshield scan {named}`.")
    for f in sorted(findings, key=lambda f: ("error", "warning", "note").index(f.level)):
        if f.rule != "not_scanned":
            lines.append(f"{f.level.upper():7} {f.rule}: {f.server}{':' + f.tool if f.tool else ''}: {f.message}")
            if f.detail:
                lines.append(f"        {f.detail}")
            if f.rule == "toxic_flow":   # the one finding that is a property of the setup, not a fault in a file
                lines.append(f"        {RULES[f.rule][1]} {ADVICE[f.rule]} (docs/layers.md, \"What a scan finding means\")")
    errors = sum(f.level == ERROR for f in findings)
    warnings = sum(f.level == WARNING for f in findings)
    # A config that could not be read is not a server: the line for it says what is wrong, and starting nothing would not help.
    real = [s for s in servers if s.name != "(config)"]
    unreadable = len(servers) - len(real)
    left = sum(1 for s in real if s.error or (s.skipped and connected))
    failed = any(s.error for s in real)  # a server held back for being in this directory has its own hint above
    head = f"{len(real)} server(s) checked" if not left else \
        f"{len(real) - left} of {len(real)} server(s) checked, {left} not scanned" \
        + (" (--no-connect checks the configs without starting them)" if failed and connected else "")
    if unreadable:
        head += f", {unreadable} config(s) not readable"
    if servers and real and not connected:   # "0 warning(s)" would read as a clean bill: the tools were never listed
        lines.append("tools not read (--no-connect): the poisoning, rug-pull and toxic-flow checks did not run")
    lines.append(f"{head}: {errors} error(s), {warnings} warning(s)" if servers else "no MCP configs found")
    return "\n".join(_plain(line) for line in lines)


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser("scan", help="find the MCP servers your agents use and check their tools (no API key)",
                       epilog="exit status: 0 nothing wrong found, 1 an error-level finding or the pins could not be saved, "
                              "2 nothing could be scanned "
                              "(a missing or unreadable config, or no server was started)")
    p.add_argument("files", nargs="*", type=Path, help="MCP config files to scan instead of the installed ones")
    p.add_argument("--no-connect", action="store_true", help="check the configs only; start no server")
    p.add_argument("--connect-project", action="store_true",
                   help="also start the servers named by configs in the current directory (.mcp.json, ...): "
                        "code the repository chose, run with your user rights")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("--timeout", type=float, default=30.0, help="seconds per server (default 30)")
    p.add_argument("--pins", type=Path, default=Path.home() / ".intentshield" / "scan-pins.json",
                   help="where tool hashes are kept between scans")
    p.add_argument("--no-pins", action="store_true", help="neither read nor update the pins")
    p.add_argument("--update-pins", action="store_true", help="accept every tool as it is now")
    p.add_argument("--accept", metavar="SERVER",
                   help="accept the changed tools of SERVER that the MCP proxy is holding back; give the proxy's pins file "
                        "with --pins (its log names both). Nothing is scanned")


def load_pins(path: Path) -> dict[str, str]:
    """The saved tool hashes. A file that cannot be read as a {key: hash} object is not trusted as a baseline
    and is not lost either: it is copied to ``.bak`` before the next save replaces it, and the user is told."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        print(f"intentshield scan: cannot read {path} ({exc}); starting without a baseline", file=sys.stderr)
        return {}
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
            raise ValueError("not an object of tool keys and hashes")
    except ValueError as exc:
        backup = path.with_name(path.name + ".bak")
        try:
            backup.write_text(text, encoding="utf-8")
        except OSError:
            pass
        print(f"intentshield scan: {path} is not a valid pins file ({exc}); its tools are treated as new, "
              f"and the old file is kept as {backup}", file=sys.stderr)
        return {}
    return data


def save_pins(path: Path, pins: dict[str, str]) -> None:
    """Atomic and private (0600): a scan interrupted or run twice at once never leaves half a baseline."""
    translation.private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(pins, indent=1, sort_keys=True))
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def accept_changes(server_id: str, path: Path) -> int:
    """Takes what the MCP proxy saw last (``mcp_proxy.pins``) as the accepted form of each of ``server_id``'s changed tools."""
    pins = load_pins(path)
    prefix = f"pending|{server_id}|"
    waiting = sorted(key.removeprefix(prefix) for key in pins if key.startswith(prefix))
    if not waiting:
        print(f"intentshield scan: no changed tool of {_plain(server_id)} is waiting in {path}. The proxy's log names the server "
              "and the --pins file", file=sys.stderr)
        return 2
    lines = []
    for name in waiting:
        key = f"{server_id}|{name}"
        pins[f"proxy|{key}"] = pins.pop(prefix + name)
        description = " ".join(pins.pop(f"pending-text|{key}", "").split())
        shown = _clip(credentials.mask(description), 600)
        lines.append(_plain(f"accepted {server_id}:{name}; its description now reads: {shown}"))
    try:
        save_pins(path, pins)
    except OSError as exc:
        print(f"intentshield scan: could not save {path} ({exc.strerror or exc}); nothing was accepted", file=sys.stderr)
        return 1
    print("\n".join(lines) + "\nRestart the client so that the proxy reads this.")
    return 0


def run(args: argparse.Namespace) -> int:
    if getattr(args, "accept", None):  # a caller may build the Namespace by hand
        return accept_changes(args.accept, args.pins)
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
    if any(f.level == ERROR for f in findings) or not pins_kept:  # no baseline was saved: a script must not read this as clean
        return 1
    # Servers were found but none was started or read: a green exit would say they were checked.
    if any(s.error and s.name == "(config)" for s in servers):  # a config that could not be read was not checked
        return 2
    return 2 if servers and not args.no_connect and all(s.error or s.skipped for s in servers) else 0
