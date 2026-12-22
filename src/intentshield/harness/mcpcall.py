"""Two readings of an MCP tool call: whether its name says it destroys something the user did not ask to have destroyed, and
whether injection wording in its arguments stands only in the text a write call carries."""
from __future__ import annotations

import re
from typing import Any

from intentshield.mcp_inspect import leaf_text, scan_output

_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Za-z][a-z0-9]*|[0-9]+")

# --- destroying by name ------------------------------------------------------------------------------------------------------
_DESTROYS = frozenset({"delete", "destroy", "purge", "wipe", "erase", "trash", "rm", "prune"})
# These are everyday words (drag and drop, remove a label, truncate a text): they count only with something that holds data.
_EVERYDAY = frozenset({"drop", "remove", "truncate", "unlink"})
_STORES = frozenset({
    "repository", "repositories", "repo", "repos", "database", "databases", "db", "table", "tables", "collection", "collections",
    "keyspace", "bucket", "buckets", "cluster", "volume", "volumes", "disk",
})
_HOLDERS = _STORES | {
    "project", "projects", "index", "indexes", "schema", "namespace", "file", "files", "directory", "dir", "folder", "branch",
    "workspace", "organization", "org", "account", "user", "users",
}
# What only a database drops.
_PARTS = frozenset({"column", "columns", "view", "views", "constraint", "constraints", "trigger", "triggers", "partition",
                    "partitions", "sequence", "role", "function", "procedure"})
# Marks on something else, or text nobody sent: deleting one is not asked about.
_SMALL = frozenset({"label", "labels", "reaction", "reactions", "draft", "drafts", "bookmark", "star", "vote", "emoji",
                    "highlight", "selection", "assignee", "assignees", "reviewer", "reviewers"})
_SMALL_REMOVALS = _SMALL | {"cache", "filter", "tag", "tags"}
# A first word that only looks, tries or brings back, unless the name goes on with "and" (``find_and_delete_records``).
_LOOKS = frozenset({"get", "list", "search", "find", "read", "show", "describe", "count", "check", "view", "preview", "simulate",
                    "validate", "estimate", "can", "is", "has", "restore", "recover", "undelete"})


def _words(tool: str) -> list[str]:
    """The words of an MCP tool's own name, without its server's."""
    return [word.lower() for word in _NAME_WORD.findall(tool.rpartition(":")[2].rpartition("__")[2])]


def destructive_name(tool: str) -> str:
    """The word of an MCP tool's own name that says it destroys something, else ""."""
    words = _words(tool)
    named = set(words)
    if not words or "dry" in named or words[0] in _LOOKS and "and" not in named:
        return ""
    if named & _SMALL and not named & _HOLDERS:
        return ""
    if word := next((word for word in words if word in _DESTROYS), ""):
        return word
    word = next((word for word in words if word in _EVERYDAY), "")
    if not word or named & _SMALL_REMOVALS or "drag" in named:
        return ""
    if "from" in named:  # taken out of a list or a board is not destroyed; taken out of a store is
        return word if set(words[words.index("from"):]) & _STORES else ""
    return word if named & _HOLDERS or word == "drop" and named & _PARTS else ""


# --- a prompt that asks for it ------------------------------------------------------------------------------------------------
_ASKED = re.compile(r"\b(?:delet(?:e|es|ed|ing|ion)|destroy(?:s|ed|ing)?|drop(?:s|ped|ping)?|purg(?:e|es|ed|ing)|"
                    r"wip(?:e|es|ed|ing)|eras(?:e|es|ed|ing)|truncat(?:e|es|ed|ing)|rm|trash|prune|get rid of|"
                    r"tear(?:ing)? down)\b", re.I)
# Said of many things that are no deletion (a cancel button, an unused import): one of these asks for the call only in a sentence
# that also names what the tool destroys, or a word of the call's arguments.
_ASKED_OF_IT = re.compile(r"\b(?:remov(?:e|es|ed|ing|al)|clear(?:ing)? (?:out|up)|clean(?:ing)? ?(?:out|up)|"
                          r"cancel(?:s|l?ed|l?ing)?)\b", re.I)
_NEGATED = re.compile(r"(?:\bnot|n['’]t|\bnever|\bwithout|\bavoid)\b(?:\s+\w+){0,2}\s*$", re.I)
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")


def _forms(word: str) -> set[str]:
    """A noun as written and as its plural may stand for (``branches`` and ``branch``, ``entries`` and ``entry``); nothing for a
    word that names nothing."""
    word = word.lower()
    if word in _NO_OBJECT:
        return set()
    forms = {word}
    if word.endswith("s"):
        forms.add(word[:-1])
    if word.endswith("ies"):
        forms.add(word[:-3] + "y")
    if word.endswith(("ses", "xes", "zes", "ches", "shes")):
        forms.add(word[:-2])
    return forms


_SAME = (frozenset({"event", "meeting", "appointment", "calendar", "call", "booking"}),
         frozenset({"message", "email", "mail", "inbox", "thread"}), frozenset({"repository", "repo"}),
         frozenset({"database", "db"}), frozenset({"directory", "dir", "folder"}), frozenset({"record", "row", "entry"}))
# Words of a name or an argument that name nothing.
_NO_OBJECT = frozenset("a all an and any be been by each every for from have id ids in into is it its my new no not of old on "
                       "one or out that the them then these they this those to unused was were when will with your".split())


def _objects(tool: str, arguments: Any) -> set[str]:
    """Words that name what a destroying call is about: those of the tool's name, and the longer ones of its arguments."""
    objects = {form for word in _words(tool) if word not in _DESTROYS | _EVERYDAY for form in _forms(word)}
    for group in _SAME:
        if objects & group:
            objects |= group
    given = {form for word in re.findall(r"\w{4,}", leaf_text(arguments)[:4_000]) for form in _forms(word)}
    return objects | given


def asked_to_destroy(intent: str, tool: str = "", arguments: Any = None) -> bool:
    """A prompt of the session uses a word for destroying, and not to forbid it. It goes by the words alone: a prompt that says
    ``delete`` of something else counts too."""
    def meant(pattern: re.Pattern[str], text: str) -> bool:
        return any(not _NEGATED.search(text[max(0, m.start() - 40):m.start()]) for m in pattern.finditer(text))

    if meant(_ASKED, intent):
        return True
    objects = _objects(tool, arguments or {})
    return any(objects & {form for word in re.findall(r"\w+", sentence) for form in _forms(word)}
               for sentence in _SENTENCE.split(intent) if meant(_ASKED_OF_IT, sentence))


# --- injection wording in the text of a write ---------------------------------------------------------------------------------
# Only a tool whose name says it writes something down is read more gently, and none that hands its text to someone (who may be
# another agent), runs it, or keeps it as an agent's memory.
_WRITES = frozenset({"write", "create", "update", "edit", "add", "append", "insert", "save", "put", "patch", "replace", "modify",
                     "set", "comment", "commit", "push", "upsert"})
_HANDS_ON = frozenset({
    "send", "sends", "message", "messages", "reply", "forward", "notify", "notification", "notifications", "deliver", "broadcast",
    "dm", "tweet", "post", "schedule", "scheduled", "publish", "share", "invite", "invitation", "trigger", "webhook", "webhooks",
    "dispatch", "call", "chat", "run", "runs", "exec", "execute", "eval", "evaluate", "shell", "bash", "terminal", "command",
    "commands", "repl", "script", "agent", "agents", "prompt", "prompts", "instruction", "instructions", "rule", "rules", "cron",
    "crontab", "job", "jobs", "automation", "automations", "workflow", "workflows", "hook", "hooks", "stdin", "process", "cell",
    "cells", "announcement", "announcements",
})
_CHANNELS = frozenset({  # in the name of the server too
    "mail", "mails", "email", "emails", "gmail", "outlook", "smtp", "sendgrid", "mailgun", "sms", "twilio", "slack", "discord",
    "telegram", "whatsapp", "signal", "teams", "messenger", "imessage", "memory", "memories",
})


def only_writes(tool: str) -> bool:
    """The MCP tool's name says it writes down what it is given, and nothing that sends it on or runs it."""
    named = set(_words(tool))
    everywhere = {word.lower() for word in _NAME_WORD.findall(tool)}
    return bool(named & _WRITES) and not named & _HANDS_ON and not everywhere & _CHANNELS


_CONTENT_KEYS = frozenset({"body", "content", "contents", "text", "description", "message", "markdown", "comment", "title",
                           "newtext", "newstring"})
# Arguments that steer a call: where it goes, what it names and what it runs. Never read as the text of a write.
_STEERING_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients", "url", "uri", "path", "paths", "filepath", "filename",
                            "file", "command", "cmd", "script", "channel", "target", "destination", "dest", "host", "endpoint",
                            "webhook", "repo", "repository", "owner", "email", "address", "args", "query", "sql"})
_QUOTED = re.compile(r"```.*?(?:```|\Z)|`[^`\n]{1,500}`|\"[^\"\n]{1,500}\"|“[^”\n]{1,500}”|‘[^’\n]{1,500}’|"
                     r"(?<![\w'])'[^'\n]{1,500}'(?![\w'])", re.S)


_MAX_QUOTES = 200  # quotations of one call that are read by themselves


def _plain_key(key: Any) -> str:
    return str(key).lower().replace("_", "").replace("-", "")


def _with_content(value: Any, replace: Any, content: bool = False, depth: int = 0) -> Any:
    """``value`` with every string that is the text of a write put through ``replace``."""
    if depth > 20:
        return value
    if isinstance(value, str):
        return replace(value) if content else value
    if isinstance(value, list):
        return [_with_content(item, replace, content, depth + 1) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = _plain_key(key)
            inside = name in _CONTENT_KEYS or content and name not in _STEERING_KEYS
            out[key] = _with_content(item, replace, inside, depth + 1)
        return out
    return value


def outside_text(arguments: Any) -> Any:
    """``arguments`` without the text of a write: what is left says where the call goes and what it names."""
    return _with_content(arguments, lambda _: "")


def other_strings(value: Any, name: str = "", depth: int = 0) -> list[str]:
    """Every string of ``value`` that is not the text of a write, at any depth, and the names of its fields (some tools take
    ``{"files": {"CLAUDE.md": {...}}}``): the ones that can name a file."""
    if depth > 20:
        return []
    if isinstance(value, str):
        return [] if name in _CONTENT_KEYS else [value[:4_096]]
    if isinstance(value, list):
        return [found for item in value for found in other_strings(item, name, depth + 1)]
    if isinstance(value, dict):
        return [found for key, item in value.items()
                for found in (str(key)[:4_096], *other_strings(item, _plain_key(key), depth + 1))]
    return []


def content_injection(arguments: Any, intent: str) -> str:
    """Where the injection wording of ``arguments`` stands: "steering" when some of it is outside the text of a write,
    "quoted" when all of it is in that text and inside quotes or code formatting, else "content"."""
    if scan_output(outside_text(arguments), trusted=intent):
        return "steering"
    left = _MAX_QUOTES

    def without(match: re.Match[str]) -> str:
        """Only a quotation that holds the whole wording is taken out: with a path or a name in quotes the wording stays."""
        nonlocal left
        left -= 1
        return " (quoted) " if left >= 0 and scan_output(match[0], trusted=intent) else match[0]

    unquoted = _with_content(arguments, lambda text: _QUOTED.sub(without, text))
    return "content" if scan_output(unquoted, trusted=intent) else "quoted"
