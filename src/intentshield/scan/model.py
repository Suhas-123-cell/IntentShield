"""The rules of ``intentshield scan``, a server found in a config file, a finding, and how text of a server is shown."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from intentshield.harness.verdict import _READ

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
# Where the IntentShield hooks would be registered for a client, to say whether it is guarded.
_HOOK_SETTINGS = {"claude-code": ".claude/settings.json", "cursor": ".cursor/hooks.json",
                  "gemini-cli": ".gemini/settings.json", "codex": ".codex/config.toml",
                  "copilot-cli": ".copilot/hooks/intentshield.json",
                  "opencode": ".config/opencode/plugins/intentshield.js"}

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
