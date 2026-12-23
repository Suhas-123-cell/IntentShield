"""The decision log of the hooks: one row for every call a hook checked, and the ``intentshield log`` command that reads it.

The log is ``decisions.db`` next to the session database (``~/.intentshield/hooks.db``). A row says when, in which harness
and directory, which tool, what the hook answered (allow, ask or deny) and why. The text of a call (the command, the path) is
kept only when the call was held, with credentials masked and cut short. An ask that a harness cannot show (Codex, Gemini
without ``--gemini-ask``) is refused by the hook; the row keeps it as an ask with ``refused`` set. A tool result that tried
to instruct the agent leaves a row too (warn, or replace when the hook replaced it).

With ``intentshield-hook ... --log-only`` the hook answers nothing, so the harness goes on as if no hook were installed, and
``enforced`` is false in the row: it says what the hook would have answered. Writing the log is best effort and never changes
an answer.
"""
from __future__ import annotations

import argparse
import functools
import json
import os
import re
import shlex
import sqlite3
import stat
import sys
import time
from collections.abc import Callable, Generator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

from intentshield import credentials, translation, winpaths
from intentshield.storage import OPEN_ATTEMPTS, OPEN_PAUSE, Migration, migrate, passing, use_wal

from .text import _private_dir, _show
from .verdict import _BUILTIN, NO_RETRY, Verdict

KEEP_DAYS = 30        # a row is forgotten this many days after it was written
MAX_ROWS = 50_000     # and the oldest go first when there are more than this
TARGET_CHARS = 200    # of a held call's command or path
REASON_CHARS = 600
_NAME_CHARS = 120     # of a tool name, a session id, a directory
_MASKED_CHARS = 4_000  # of a text read for credentials before it is cut: the scan is linear in it
_WRITE_TIMEOUT = 0.2  # seconds a hook waits for a locked log before it gives the row up (the hook is on the agent's way)
HELD = ("ask", "deny")
RESULT = ("warn", "replace")
RELAXED = "relaxed"   # a call the rules would have asked about, let through by an entry of the user's allow list
_COLUMNS = ("at", "harness", "session", "cwd", "event", "tool", "kind", "decision", "reason", "target", "rule", "enforced",
            "refused")
_ADDED = {"refused": "0", "rule": "''"}   # columns that a log of an earlier version lacks, and what stands for them
# What ``translation.Semantics.mode_note`` puts in a reason (how the session was read). The log keeps it
# after the reason, and the reader takes it off again.
MODE_NOTE = " [IntentShield read this session as "
# What ``translation.ask_refusal`` puts after the rule's own reason when it sends an ask as a refusal (a harness that cannot ask).
ASK_REFUSED = " (IntentShield wanted the user to confirm this call, but "


def _schema_1(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS decisions (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, "
               "harness TEXT NOT NULL, session TEXT NOT NULL, cwd TEXT NOT NULL, event TEXT NOT NULL, tool TEXT NOT NULL, "
               "kind TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, target TEXT NOT NULL, "
               "enforced INTEGER NOT NULL)")
    db.execute("CREATE INDEX IF NOT EXISTS decisions_at ON decisions (at)")


def _schema_2(db: sqlite3.Connection) -> None:
    """``refused``: the rule asked, and the harness cannot ask, so the hook refused (``decision`` stays ``ask``)."""
    if not any(row[1] == "refused" for row in db.execute("PRAGMA table_info(decisions)")):
        db.execute("ALTER TABLE decisions ADD COLUMN refused INTEGER NOT NULL DEFAULT 0")


def _schema_3(db: sqlite3.Connection) -> None:
    """``rule``: the id of the rule that held the call, as ``intentshield check`` prints it."""
    if not any(row[1] == "rule" for row in db.execute("PRAGMA table_info(decisions)")):
        db.execute("ALTER TABLE decisions ADD COLUMN rule TEXT NOT NULL DEFAULT ''")


# The version of the database is kept in ``PRAGMA user_version`` (see ``storage.migrate``).
MIGRATIONS: tuple[Migration, ...] = (_schema_1, _schema_2, _schema_3)
SCHEMA_VERSION = len(MIGRATIONS)


def log_path(db: str | Path) -> Path:
    """The decision log that belongs to the session database ``db``: ``decisions.db`` in the same directory."""
    return Path(db).with_name("decisions.db")


# Secrets a command line carries that have no shape of their own (``credentials`` knows the keys of providers by their
# shape): the value after a name such as password, secret or token (joined with = or :, or after a space when the name is a
# flag or an identifier with an underscore: ``--password V``, ``aws_secret_access_key V``), after ``Bearer`` and the
# Authorization and cookie headers, after ``-u user:``, ``-p`` and ``sshpass -p``, the here-string of ``--password-stdin`` and
# a private key from its BEGIN line on. A name that ends in ``_KEY`` or ``-KEY`` (``STRIPE_KEY``, ``signing-key``) is one too,
# but the bare word is not (``--key 2``, ``MONKEY``). Three tools take a secret in a place of their own and are read only inside
# their own command: curl (``--user``, ``--proxy-user``), redis-cli (``-a``) and az login (``-p``). Three shapes are masked by
# their form: a Vault token (``hvs.``, or the older ``s.`` and 24 letters and digits), a Slack webhook path and the key of a
# Sentry DSN. A plain word is not a name: ``grep -r password src/`` stays as typed. Every quantifier is bounded, so the scan is
# linear.
_WORD = (r"(?:passw(?:or)?d|passphrase|(?<=[_-])pass|(?<=[_-])pwd|secret|token|api[_-]?key|access[_-]?key|credential"
         r"|private[_-]?key|(?<=[A-Za-z0-9][_-])key)")
_VALUE = r"""(?:\[[^\]\n]{1,80}\]|"[^"\n]{1,2000}"|'[^'\n]{1,2000}'|["'][^"'\n]{1,2000}|[^\s'"]{1,2000})"""
_LATER = r"(?![-$|&;<>])"  # a value that is not the next flag, a variable, an operator or a redirection
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY"
                          r"(?: BLOCK)?-----|\Z)")
_NAMED_SECRET = re.compile(rf"(?i)(?P<head>{_WORD}[\w-]{{0,40}}['\"]?\s{{0,3}}[=:]\s{{0,3}})(?P<value>{_VALUE})")
_SPACED_SECRET = re.compile(rf"(?i)(?P<head>(?<![\w\[-])(?:(?=-)|(?=[\w-]{{0,80}}_))[\w-]{{0,40}}?{_WORD}"
                            rf"(?:[_-](?!(?:stdin|file|env|from)\b)\w{{1,20}}){{0,3}}\s{{1,3}}){_LATER}(?P<value>{_VALUE})")
_AUTHORIZATION = re.compile(rf"(?i)(?P<head>\bauthorization['\"]?\s{{0,3}}[=:]\s{{0,3}}"
                            rf"(?:(?:bearer|basic|token|digest)\s{{1,3}})?)(?P<value>{_VALUE})")
_HEADER_FLAG = re.compile(r"(?i)(?P<head>(?:^|(?<=\s))(?:-H\s{0,3}|--header[=\s]\s{0,3})(?P<q>['\"])?[\w-]{0,40}?"
                          r"(?:auth|token|key|secret|cookie)[\w-]{0,40}\s{0,3}:\s{0,3})"
                          r"(?P<value>(?(q)[^'\"\n]{1,2000}|[^\s'\"]{1,2000}))")
_BEARER = re.compile(rf"(?i)(?P<head>\b(?:bearer|basic)\s{{1,3}})(?P<value>{_VALUE})")
_FLAG_SECRET = re.compile(rf"(?P<head>(?:^|(?<=\s))(?:-u\s{{0,3}}[^\s:]{{1,200}}:|-p(?=\S)))(?P<value>{_VALUE})")
_SSHPASS = re.compile(rf"(?P<head>\bsshpass\s{{1,3}}(?:[^\s|;&]{{1,60}}\s{{1,3}}){{0,3}}?-p\s{{1,3}}){_LATER}(?P<value>{_VALUE})")
# ``docker login -u me -p PASSWORD``: for a registry login a spaced ``-p`` is a password (``psql -p 5432`` and
# ``gh auth login -p ssh`` are not)
_LOGIN = re.compile(rf"(?P<head>\b(?:docker|podman|nerdctl|buildah|skopeo|oras|helm|crane)\s{{1,3}}"
                    rf"(?:registry\s{{1,3}}|auth\s{{1,3}})?"
                    rf"login\s{{1,3}}(?:[^\s|;&]{{1,200}}\s{{1,3}}){{0,6}}?-p\s{{1,3}}){_LATER}(?P<value>{_VALUE})")
_STDIN_TEXT = re.compile(rf"(?P<head>--password-stdin[^\n|;&<]{{0,100}}<<<\s{{0,3}})(?P<value>{_VALUE})")
_COOKIE = r"(?=['\"]?[^\s'\";]{1,100}=)"  # a cookie, not the name of a cookie jar file
_COOKIE_LONG = re.compile(rf"(?P<head>(?:^|(?<=\s))--cookie[=\s]\s{{0,3}}){_COOKIE}(?P<value>{_VALUE})")
_COOKIE_SHORT = re.compile(rf"(?P<head>(?:^|(?<=\s))-b\s{{0,3}}){_COOKIE}(?P<value>{_VALUE})")
_CURL = re.compile(r"\bcurl\b[^|;&\n]{0,2000}")
_CURL_USER = re.compile(rf"(?P<head>(?:^|(?<=\s))(?:--user|--proxy-user|-U)(?:=|\s{{1,3}})[^\s:]{{1,200}}:)(?P<value>{_VALUE})")
_REDIS_CLI = re.compile(r"\bredis-cli\b[^|;&\n]{0,2000}")
_REDIS_AUTH = re.compile(rf"(?P<head>(?:^|(?<=\s))(?:-a|--pass)\s{{1,3}}){_LATER}(?P<value>{_VALUE})")
_AZ_LOGIN = re.compile(r"\baz\s{1,3}login\b[^|;&\n]{0,2000}")
_AZ_PASSWORD = re.compile(rf"(?P<head>(?:^|(?<=\s))-p\s{{1,3}}){_LATER}(?P<value>{_VALUE})")
# A Vault token is a secret by its shape alone. The old ``s.`` token has no prefix to tell it by, so it must stand alone and
# hold a letter and a digit (24 random letters and digits all but always do).
_VAULT = re.compile(r"(?P<head>)(?P<value>(?<![\w./-])(?:hv[sbr]\.[\w-]{20,200}|s\.(?=[A-Za-z0-9]{0,23}\d)"
                    r"(?=[A-Za-z0-9]{0,23}[A-Za-z])[A-Za-z0-9]{24})(?![\w.-]))")
_SLACK_HOOK = re.compile(r"(?P<head>\bhooks\.slack\.com/(?:services|triggers|workflows)/)(?P<value>[\w/-]{1,200})")
# The key of a Sentry DSN (``https://KEY@o1.ingest.sentry.io/1``, or a key of 32 hex digits on another host).
_SENTRY_DSN = re.compile(r"(?P<head>\bhttps?://)(?P<value>(?:\w{8,64}(?::\w{1,64})?(?=@[\w.-]{0,100}sentry\.io\b)"
                         r"|[0-9a-f]{32}(?=@[\w.-]{1,100}/\d{1,12}\b)))")
_SECRET_PATTERNS = (_AUTHORIZATION, _HEADER_FLAG, _NAMED_SECRET, _SPACED_SECRET, _BEARER, _FLAG_SECRET, _SSHPASS, _LOGIN,
                    _STDIN_TEXT, _COOKIE_LONG, _VAULT, _SLACK_HOOK, _SENTRY_DSN)
# (the command's own text, the patterns read only inside it): ``-b`` is a cookie for curl, and ``git checkout -b`` is not
_IN_COMMAND = ((_CURL, (_COOKIE_SHORT, _CURL_USER)), (_REDIS_CLI, (_REDIS_AUTH,)), (_AZ_LOGIN, (_AZ_PASSWORD,)))
_MASK = "[masked]"
_DONE = re.compile(r"(?:\w+\s{1,3})?\[[^\]\n]{1,80}\]")  # a value that is already a mask: ``[masked]``, ``[anthropic_key sk-a…]``


# A token a reason already shows cut short (``ghp_…``, as ``credentials.masked`` writes it): not a secret.
_ABBREVIATED = re.compile(r"[\w-]{1,8}…")
# The punctuation a sentence or a command puts after a value (``(github_token ghp_x); confirm it``, ``--password x;``): it is not
# part of the secret, and the mask must not eat it. (``!`` and ``?`` are not here: a password ends in them.)
_TAIL = re.compile(r"[)\]};,.]+$")


def _hide(match: re.Match[str]) -> str:
    value = match["value"]
    if _DONE.fullmatch(value.strip("'\"")):
        return match["head"] + value
    tail = _TAIL.search(value)
    value, after = (value[:tail.start()], tail[0]) if tail and tail.start() else (value, "")
    return match["head"] + (value if _ABBREVIATED.fullmatch(value) else _MASK) + after


def _in_command(text: str, patterns: tuple[re.Pattern[str], ...]) -> str:
    for pattern in patterns:
        text = pattern.sub(_hide, text)
    return text


def _in_match(patterns: tuple[re.Pattern[str], ...], match: re.Match[str]) -> str:
    return _in_command(match[0], patterns)


def _without_mode_note(reason: str) -> str:
    """``reason`` without the note about how the session was read that the hook adds after it
    (``translation.Semantics.mode_note``), and without what can follow the note in the reply: the words that say why an ask was
    passed on, or the words that tell the model not to retry. The reply to the harness has them, the stored row does not."""
    cut = reason.rfind(MODE_NOTE)
    if cut < 0:
        return reason
    # only a note in the hook's own shape at the very end: one that the command text puts in the middle stays
    return reason[:cut].rstrip() if _MODE_TAIL.fullmatch(reason[cut:].removesuffix(NO_RETRY).rstrip()) else reason


# ``translation.Semantics.mode_note``: the mode, how it was read (with the ancestry source in brackets), and the words that say
# why an ask was passed on, if any.
_MODE_TAIL = re.compile(r" \[IntentShield read this session as (?:interactive|headless|yolo|unknown): [^\[\]\n]{0,300}"
                        r"(?: \[ancestry: [^\[\]\n]{0,80}\])?\](?: [^\[\]\n]{1,400}\.)?")


def _kept(text: Any, limit: int) -> str:
    """``text`` as the log keeps it: credentials and the secrets a command line names masked, then cut to ``limit``
    characters."""
    text = text if isinstance(text, str) else "" if text is None else str(text)
    if len(text) > _MASKED_CHARS:
        text = text[:_MASKED_CHARS]
    text = _PRIVATE_KEY.sub("[private_key]", text)  # before the scan below, which would mask the header line only
    try:
        masked = credentials._masked_text(text)
    except Exception:  # a text the scan cannot read is not kept at all
        return ""
    for pattern in _SECRET_PATTERNS:
        masked = pattern.sub(_hide, masked)
    for command, inside in _IN_COMMAND:
        masked = command.sub(functools.partial(_in_match, inside), masked)
    return masked if len(masked) <= limit else masked[: limit - 1] + "…"


class DecisionLog:
    """The log file. ``readonly`` opens an existing file without creating, migrating or tidying it."""

    def __init__(self, path: str | Path, clock: Callable[[], float] = time.time, readonly: bool = False) -> None:
        self.path, self.clock = Path(path), clock
        if readonly:
            self.db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=_WRITE_TIMEOUT)
            return
        _private_dir(self.path.parent)
        if not self.path.exists():  # what the agent tried to run, in the user's projects: the user's only
            self.path.touch(mode=0o600)
        self.db = sqlite3.connect(self.path, timeout=_WRITE_TIMEOUT, isolation_level=None)
        try:
            use_wal(self.db)
            version = migrate(self.db, MIGRATIONS, ("decisions",))
            try:
                self.db.execute("DELETE FROM decisions WHERE at < ?", (self.clock() - KEEP_DAYS * 86_400,))
                keep = MAX_ROWS - 1  # room for the row this process adds
                self.db.execute("DELETE FROM decisions WHERE id <= (SELECT max(id) FROM decisions) - ?", (keep,))
            except sqlite3.Error:
                if version <= SCHEMA_VERSION:
                    raise
                # written by a newer release, which may have changed what this tidying reads: the old rows stay
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def add(self, *, harness: str, session: str, cwd: str, event: str, tool: str, kind: str, decision: str, reason: str = "",
            target: str = "", rule: str = "", enforced: bool = True, refused: bool = False, note: str = "") -> None:
        self.db.execute(
            "INSERT INTO decisions (at, harness, session, cwd, event, tool, kind, decision, reason, target, rule, enforced, "
            "refused) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.clock(), harness, _kept(session, _NAME_CHARS), _kept(cwd, _NAME_CHARS * 4), _kept(event, _NAME_CHARS),
             _kept(tool, _NAME_CHARS), kind, decision,
             _kept(_without_mode_note(reason), REASON_CHARS) + (" " + _kept(note, REASON_CHARS) if note else ""),
             _kept(target, TARGET_CHARS), _kept(rule, TARGET_CHARS), int(enforced), int(refused)))

    def _has(self, column: str) -> bool:
        """False for a log written before ``column`` existed and opened read-only (nothing migrates it then)."""
        return any(row[1] == column for row in self.db.execute("PRAGMA table_info(decisions)"))

    def _select(self) -> str:
        return ", ".join(c if c not in _ADDED or self._has(c) else _ADDED[c] for c in _COLUMNS)

    def _where(self, since: float | None, harness: str | None, decisions: tuple[str, ...] | None) -> tuple[str, list[Any]]:
        clauses: list[str] = ["1"]
        values: list[Any] = []
        if since is not None:
            clauses.append("at >= ?")
            values.append(since)
        if harness:
            clauses.append("harness = ?")
            values.append(harness)
        if decisions is not None:
            clauses.append(f"decision IN ({', '.join('?' * len(decisions))})")
            values.extend(decisions)
        return " AND ".join(clauses), values

    def rows(self, since: float | None = None, harness: str | None = None, decisions: tuple[str, ...] | None = None,
             limit: int | None = None) -> list[dict[str, Any]]:
        """The rows, oldest first; with ``limit`` the newest that many."""
        where, values = self._where(since, harness, decisions)
        found = self.db.execute(f"SELECT {self._select()} FROM decisions WHERE {where} ORDER BY id DESC"  # noqa: S608
                                + (" LIMIT ?" if limit is not None else ""), [*values, *([limit] if limit is not None else [])])
        out = [dict(zip(_COLUMNS, row, strict=True)) for row in found]
        for row in out:  # the types the printer expects, whatever another writer left in a column
            for column in _COLUMNS[1:-2]:
                row[column] = row[column] if isinstance(row[column], str) else "" if row[column] is None else str(row[column])
            row["at"] = float(row["at"]) if isinstance(row["at"], (int, float)) else 0.0
            row["enforced"] = bool(row["enforced"])
            row["refused"] = bool(row["refused"])
            row["reason"] = _without_mode_note(row["reason"])  # rows an earlier version wrote still carry the note
        return out[::-1]

    def counts(self, since: float | None = None, harness: str | None = None) -> dict[tuple[str, bool], int]:
        """How many rows there are of each decision, enforced and not."""
        where, values = self._where(since, harness, None)
        found = self.db.execute(f"SELECT decision, enforced, count(*) FROM decisions WHERE {where} GROUP BY decision, enforced",  # noqa: S608
                                values)
        return {(decision, bool(enforced)): n for decision, enforced, n in found}

    def refused_asks(self, since: float | None = None, harness: str | None = None) -> dict[bool, int]:
        """How many of the asks were refused because the harness cannot ask, enforced (True) and not (False)."""
        if not self._has("refused"):
            return {}
        where, values = self._where(since, harness, ("ask",))
        found = self.db.execute(f"SELECT enforced, count(*) FROM decisions WHERE {where} AND refused = 1 GROUP BY enforced",  # noqa: S608
                                values)
        return {bool(enforced): n for enforced, n in found}

    def rules(self, since: float | None = None, harness: str | None = None) -> list[tuple[str, int]]:
        """(rule id, how many calls it held), the most frequent first."""
        if not self._has("rule"):
            return []
        where, values = self._where(since, harness, HELD)
        found = self.db.execute(f"SELECT rule, count(*) AS n FROM decisions WHERE {where} AND rule != '' "  # noqa: S608
                                "GROUP BY rule ORDER BY n DESC, rule", values)
        return [(str(rule), n) for rule, n in found]


# --- what a hook writes -------------------------------------------------------------------------------------------------------

def answer(harness: str, reply: Any) -> tuple[str, str]:
    """(allow, ask or deny; the reason) of a hook's reply to a call, read from the reply format of ``harness``."""
    if not isinstance(reply, dict):
        return "allow", ""
    if harness == "cursor":
        decision, reason = reply.get("permission"), reply.get("user_message") or reply.get("agent_message")
    elif harness == "gemini":
        decision, reason = reply.get("decision"), reply.get("reason")
    else:
        inner = reply.get("hookSpecificOutput")
        inner = inner if isinstance(inner, dict) else {}
        decision, reason = inner.get("permissionDecision"), inner.get("permissionDecisionReason")
    return (decision, str(reason or "")) if decision in HELD else ("allow", "")


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _target(kind: str, value: Any) -> str:
    """The text of a tool's target: a string as it is, an argv (Codex: ``["bash", "-lc", "..."]``) joined into one command line
    as ``builtin.py`` reads it, several paths with spaces."""
    if isinstance(value, list) and value:
        words = [str(word) for word in value]
        return words[0] if kind == "shell" and len(words) == 1 else shlex.join(words) if kind == "shell" else " ".join(words)
    return _text(value)


def describe(harness: str, event: dict[str, Any]) -> tuple[str, str, str]:
    """(tool, kind, target) of a hook event: the tool as the log names it (``Bash``, ``server:tool``), its kind (shell, read,
    write, fetch, mcp...) and the text that names what it acts on (the command, the path), empty for an MCP tool."""
    name = _text(event.get("tool_name"))
    given = event.get("tool_input")
    given = given if isinstance(given, dict) else {}
    if harness == "cursor":
        hook = _text(event.get("hook_event_name"))
        if hook.endswith("ShellExecution"):
            return "shell", "shell", _text(event.get("command"))
        if hook == "beforeReadFile":
            return "read", "read", _text(event.get("file_path"))
        return f"{_text(event.get('mcp_server_name')) or _text(event.get('server')) or 'mcp'}:{name}", "mcp", ""
    context = event.get("mcp_context")
    if harness == "gemini" and isinstance(context, dict):
        server = _text(context.get("server_name")) or _text(context.get("serverName")) or "mcp"
        return f"{server}:{_text(context.get('tool_name')) or name}", "mcp", ""
    if name.startswith("mcp__") and "__" in name[5:]:
        server, _, tool = name[5:].partition("__")
        return f"{server}:{tool}", "mcp", ""
    if name in _BUILTIN:
        kind, key = _BUILTIN[name]
        value = given.get(key)
        if value is None and kind == "shell":  # the other name of the field, as builtin.py reads it
            value = given.get("command" if key != "command" else "cmd")
        return name, kind, _target(kind, value)
    return name or "unknown", "mcp" if name.startswith("mcp") else "other", _target("shell", given.get("command"))


def record(path: str | Path, harness: str, event: Any, reply: Any = None, *, enforced: bool = True,
           flagged: Verdict | None = None, failure: str = "", builtin_tools: bool = True,
           relaxed: tuple[str, str] | None = None, ask_refused: bool = False, rule: str = "", note: str = "",
           hide: Callable[[str], str] = str) -> None:
    """Writes the row of one hook event, if it has one: a call (what ``reply`` answers, or a refusal for ``failure``, the reason
    the hook could not check it), or a result the guard flagged (``flagged``, the verdict of the scan). A call to a built-in
    tool that a hook without ``builtin_tools`` let pass was not checked, and leaves no row. A call that passed because an entry
    of the user's allow list covered the rules' ask (``relaxed``: the entry and the rules' reason) keeps its text, like a held
    one, so the user can see what the list let through. A refusal that the hook made of an ask, because the harness cannot ask,
    is kept as an ask with ``refused`` set and the rule's own reason (the reply says so with the translation's note, or the caller
    does with ``ask_refused``, for a hook that runs without a translation). ``rule``: the id of the rule.
    ``hide`` masks what the guard knows to be secret in the text that is kept. Never raises: a log that cannot be written is
    said on stderr and the hook's answer stands."""
    try:
        if not isinstance(event, dict):
            return
        name = _text(event.get("hook_event_name"))
        tool, kind, target = describe(harness, event)
        refused = False
        if name in translation.CALL_EVENTS or (failure and translation.looks_like_call(event)):
            decision, reason = ("deny", failure) if failure else answer(harness, reply)
            if decision == "deny" and not failure and (asked := _ask_refused(reason, ask_refused)) is not None:
                decision, reason, refused = "ask", asked, True  # the rule asked; the harness cannot
            if decision not in HELD and relaxed is not None:
                decision = RELAXED
                reason = f"allow list entry: {relaxed[0]}. Without it, the hook would have asked: {relaxed[1]}"
            elif decision not in HELD:
                if kind != "mcp" and not builtin_tools:
                    return
                target = ""
        elif flagged is not None and flagged.findings and not failure:
            decision = "replace" if flagged.decision == "deny" else "warn"
            kind, target = "result", ""
            reason = flagged.reason or flagged.context or ", ".join(flagged.findings)
        else:
            return
        session = event.get("session_id") or event.get("conversation_id") or ""  # as the harness named it, or none
        _write(Path(path), dict(harness=harness, session=str(session), cwd=_text(event.get("cwd")), event=name, tool=tool,
                                kind=kind, decision=decision, reason=hide(reason), target=hide(target), enforced=enforced,
                                refused=refused, rule=hide(rule) if decision in HELD else "", note=note))
    except Exception as exc:  # a locked, full or unwritable log
        print(f"IntentShield could not write its decision log {path}: {type(exc).__name__}: {exc}", file=sys.stderr)


def _ask_refused(reason: str, said: bool) -> str | None:
    """The rule's own reason when the refusal ``reason`` was an ask the harness cannot show, else None. It is one when it carries
    the note of ``translation.ask_refusal`` (the reason before the note is the rule's) or when the caller ``said`` so (the
    reason, without the words that tell the model not to retry, is the rule's)."""
    cut = reason.rfind(ASK_REFUSED)
    if cut >= 0 and translation.APPROVE_DOC in reason[cut:]:
        return reason[:cut].rstrip()
    return reason.removesuffix(NO_RETRY).rstrip() if said else None


def _damaged(exc: sqlite3.Error) -> bool:
    """True for an error that says the file is no database or is broken, not for a lock, a full disk or a missing permission."""
    text = str(exc).lower()
    return "locked" not in text and (type(exc) is sqlite3.DatabaseError or "not a database" in text or "malformed" in text)


MAX_ASIDE = 10  # damaged copies kept: decisions.db.corrupt, then .corrupt.1 to .corrupt.9 (after that the last is replaced)
_ASIDE_WAIT = 1.0  # seconds a hook waits for the others that have a damaged log open, before it gives the row up

try:
    import fcntl
except ImportError:  # Windows: no lock file; the file's identity is still checked before it is moved
    fcntl = None  # type: ignore[assignment]


@contextmanager
def _log_lock(path: Path, moving: bool = False) -> Generator[None, None, None]:
    """Hooks that write to the log share this lock, and one that is ``moving`` a damaged log has it alone. Hooks of parallel tool
    calls start together, so without it a second one that saw the damage could move the first one's new file. And a hook that had
    opened the damaged file before the move would find the new log's journal under the old name: SQLite then writes that journal
    into the file it has open, the damaged copy, and deletes it. A hook that waited too long gives its row up. Where there is no
    lock (no ``fcntl``, a directory that cannot be written) the check of the file's identity (``_set_aside``) is the only guard.
    The lock file is opened without blocking and without following a link, and used only when it is a plain file: a named pipe
    there would otherwise hold the hook until something reads it."""
    handle: int | None = None
    if fcntl is not None:
        try:
            handle = os.open(path.with_name(path.name + ".lock"),
                             os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0), 0o600)
            if not stat.S_ISREG(os.fstat(handle).st_mode):
                raise OSError("the lock is not a plain file")
            deadline = time.monotonic() + (_ASIDE_WAIT if moving else _WRITE_TIMEOUT)
            while True:
                try:
                    fcntl.flock(handle, (fcntl.LOCK_EX if moving else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                    break
                except BlockingIOError:   # any other error, such as a file system without locks: there is none then
                    if time.monotonic() >= deadline:
                        os.close(handle)
                        others = "other hooks have the damaged log open" if moving else "another hook is moving the damaged log"
                        raise sqlite3.OperationalError(f"database is locked: {others}") from None
                    time.sleep(0.005)
        except OSError:
            if handle is not None:
                os.close(handle)
                handle = None
    try:
        yield
    finally:
        if handle is not None:
            os.close(handle)  # closing it releases the lock


def _aside_name(path: Path) -> Path:
    """Where the next damaged copy goes: ``decisions.db.corrupt`` if it is free, else the first free of ``.corrupt.1`` to
    ``.corrupt.9``; with all of them taken the last one is replaced, so the first damaged copy (the one nearest the cause)
    stays."""
    names = [path.with_name(path.name + ".corrupt"), *(path.with_name(f"{path.name}.corrupt.{n}") for n in range(1, MAX_ASIDE))]
    return next((name for name in names if not name.exists()), names[-1])


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        found = os.stat(path)
    except OSError:
        return None
    return found.st_dev, found.st_ino


def _set_aside(path: Path) -> bool:
    """Moves a damaged log to ``decisions.db.corrupt`` (or the next free numbered name: a copy set aside earlier is kept) so the
    next write starts a new one, and says so on stderr. False when the file reads fine after all, or is not the file that was
    probed any more (another hook has already replaced it). No other hook has the log open meanwhile (``_log_lock``)."""
    with _log_lock(path, moving=True):
        probed = _identity(path)
        try:
            with closing(sqlite3.connect(path, timeout=_WRITE_TIMEOUT)) as db:
                db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            return False
        except sqlite3.Error as exc:
            if not _damaged(exc):
                return False
        if probed is None or _identity(path) != probed:  # another hook moved the damaged file and started a new one
            return False
        aside = _aside_name(path)
        try:
            # The rest of the old file must not be read into the new one. It goes first: once the file has moved, another hook can
            # start the new log, and these names are then that log's.
            for suffix in ("-wal", "-shm"):
                path.with_name(path.name + suffix).unlink(missing_ok=True)
            os.replace(path, aside)
        except OSError as exc:   # the name is a directory, or the directory cannot be written: the log stays where it is
            print(f"IntentShield: the decision log {path} is damaged and could not be moved to {aside} ({exc.strerror}); "
                  "calls are still checked, but not logged.", file=sys.stderr)
            return False
    print(f"IntentShield: the decision log {path} was damaged, so it was moved to {aside} and a new one is started. "
          "The rows of the old file are not read any more.", file=sys.stderr)
    return True


def _write(path: Path, row: dict[str, Any]) -> None:
    may_set_aside = True
    for attempt in range(OPEN_ATTEMPTS):
        try:
            with _log_lock(path):
                log = DecisionLog(path)
                try:
                    log.add(**row)
                finally:
                    log.close()
            return
        except sqlite3.DatabaseError as exc:
            if attempt == OPEN_ATTEMPTS - 1:
                raise
            if passing(exc):
                time.sleep(OPEN_PAUSE)
            elif may_set_aside and _damaged(exc):
                may_set_aside = False
                _set_aside(path)  # moved, or already replaced by another hook: either way the next try opens a readable file
            else:
                raise


def silent(harness: str, event: Any) -> dict[str, Any] | None:
    """The reply of a hook that has no opinion and adds nothing: what ``--log-only`` answers to every event. Cursor reads no
    reply at all as a failure, so it gets its empty forms."""
    if harness != "cursor":
        return None
    name = event.get("hook_event_name") if isinstance(event, dict) else ""
    if name == "beforeSubmitPrompt":
        return {"continue": True}
    return {"permission": "allow"} if name == "beforeReadFile" else {}


# --- intentshield log ---------------------------------------------------------------------------------------------------------

_SINCE = re.compile(r"([1-9]\d{0,4})([mhd])")
_UNIT = {"m": (60, "minute"), "h": (3600, "hour"), "d": (86_400, "day")}
_MAX_SINCE = 366 * 86_400


def _since(text: str) -> tuple[float, str]:
    """(seconds, words) of ``30m``, ``12h`` or ``7d``."""
    match = _SINCE.fullmatch(text.strip())
    seconds = int(match[1]) * _UNIT[match[2]][0] if match else 0
    if not match or seconds > _MAX_SINCE:
        raise argparse.ArgumentTypeError(f"{text!r} is not a time span: a whole number of minutes, hours or days up to 366 days, "
                                         "written 30m, 12h or 7d")
    return seconds, f"{int(match[1])} {_UNIT[match[2]][1]}{'' if match[1] == '1' else 's'}"


def _count(n: str) -> int:
    if not 1 <= (number := int(n)) <= MAX_ROWS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_ROWS}")
    return number


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser("log", help="print what the hooks decided: the calls they asked about or refused, and why",
                       description="Prints the decision log of the hooks: how many calls they checked, and each call they asked "
                                   "about or refused, with the reason. A hook installed with --log-only blocks nothing; its "
                                   "rows say what it would have done.")
    p.add_argument("--db", default=os.getenv("INTENTSHIELD_HOOK_DB") or str(Path.home() / ".intentshield" / "hooks.db"),
                   help="the hooks' session database; the log is decisions.db next to it (default ~/.intentshield/hooks.db)")
    p.add_argument("--since", type=_since, default=_since("7d"), metavar="SPAN",
                   help="how far back to read: 30m, 12h, 7d (default 7d; rows are kept for 30 days)")
    p.add_argument("--harness", choices=("claude", "codex", "copilot", "cursor", "gemini", "opencode"), default=None,
                   help="only the rows of one harness")
    p.add_argument("--all", action="store_true", help="also list the calls that were allowed (their text is not kept)")
    p.add_argument("-n", "--limit", type=_count, default=50, metavar="N", help="list the newest N rows (default 50)")
    p.add_argument("--json", action="store_true", help="print the rows as JSON, one object a line, and no summary")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _summary(counts: dict[tuple[str, bool], int], span: str, path: Path, refused: dict[bool, int] | None = None,
             rules: list[tuple[str, int]] | None = None) -> list[str]:
    refused = refused or {}
    calls = sum(n for (decision, _), n in counts.items() if decision not in RESULT)
    lines = [f"IntentShield decisions, last {span} ({path}): {_plural(calls, 'call')} checked."]
    # an ask that the harness cannot show is a refusal for the agent: it counts as one, and is told apart in a note
    asked, denied = counts.get(("ask", True), 0) - refused.get(True, 0), counts.get(("deny", True), 0) + refused.get(True, 0)
    if asked + denied or any(enforced for _, enforced in counts):
        note = (f" ({refused[True]} of them asks that this harness cannot show)" if refused.get(True) else "")
        lines.append(f"  enforced: {asked} asked about, {denied} refused{note}")
    if any(not enforced for _, enforced in counts):
        lines.append(f"  log-only: {counts.get(('ask', False), 0) - refused.get(False, 0)} would have been asked about, "
                     f"{counts.get(('deny', False), 0) + refused.get(False, 0)} would have been refused")
    if rules:
        more = f" and {_plural(len(rules) - 5, 'other rule')}" if len(rules) > 5 else ""
        lines.append(f"  held by: {', '.join(f'{_show(rule, 60)} {n}' for rule, n in rules[:5])}{more}")
    if listed := sum(n for (decision, _), n in counts.items() if decision == RELAXED):
        lines.append(f"  {_plural(listed, 'call')} let through by your allow list (`intentshield allow list`)")
    if results := sum(n for (decision, _), n in counts.items() if decision in RESULT):
        lines.append(f"  {_plural(results, 'tool result')} flagged for trying to instruct the agent")
    return lines


def _line(row: dict[str, Any]) -> list[str]:
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(row["at"]))
    except (OverflowError, OSError, ValueError):  # a time no calendar holds
        stamp = "----------------"
    decision = "ask, refused on this harness" if row["refused"] else row["decision"]
    what = "allow-listed" if row["decision"] == RELAXED else decision if row["enforced"] else f"would {decision}"
    head = f"{stamp}  {row['harness']:<6}  {what:<13}  {_show(row['tool'], _NAME_CHARS)}"
    if row["target"]:
        head += f"  {_show(row['target'], TARGET_CHARS + 20)}"
    reason = row["reason"].removeprefix("IntentShield: ")
    by = f"  [{_show(row['rule'], 80)}]" if row["rule"] else ""
    return [head, *([f"    {_show(reason, REASON_CHARS + 20)}{by}"] if reason else [])]


def _ways(rows: list[dict[str, Any]]) -> list[str]:
    """What the user can do about the asks among ``rows``."""
    asks = [row for row in rows if row["decision"] == "ask"]
    own = [row for row in asks if row["rule"].startswith(("own", "repository"))]
    sourced = [row for row in asks if row not in own and "a tool output" in row["reason"]
               and ("not from the user" in row["reason"] or "not the user" in row["reason"])]
    ways = []
    by_rule = any(row["kind"] != "mcp" and row["rule"] != "session" for row in asks if row not in own + sourced)
    if by_rule and not winpaths.WINDOWS:   # no allow list is read there
        ways.append("To let a command or a file that is asked about pass from now on: `intentshield allow --help`.")
    if sourced:
        ways.append("To let a value from a tool output pass: name it in your next prompt.")
    if any(row["rule"].startswith("own") for row in own):
        ways.append("To take off a rule of your own: `intentshield rule list`.")
    if any(row["rule"].startswith("repository") for row in own):
        ways.append("To see the rules of a repository, run there: `intentshield rule list --repository`.")
    if asks and not ways:
        ways.append(f"What you can do about an ask: {translation.APPROVE_DOC}")
    return ways


def run(args: argparse.Namespace) -> int:
    path = log_path(args.db)
    seconds, span = args.since
    how = ("The hooks write a row for every call they check once they are installed (`intentshield install <harness>`; "
           "add --log-only to record without blocking).")
    if not path.exists():
        if not args.json:
            print(f"No decisions recorded yet: {path} does not exist. {how}")
        return 0
    try:
        log = DecisionLog(path, readonly=True)
        try:
            since = time.time() - seconds
            wanted = None if args.all else (*HELD, *RESULT, RELAXED)
            counts = log.counts(since, args.harness)
            refused = log.refused_asks(since, args.harness)
            rules = log.rules(since, args.harness)
            others = sum(log.counts(since).values()) if args.harness and not counts else 0
            rows = log.rows(since, args.harness, wanted, args.limit)
            total = sum(n for (decision, _), n in counts.items() if wanted is None or decision in wanted)
        finally:
            log.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        print(f"intentshield log: cannot read {path} ({exc}). It holds the record of past decisions only: move it aside and "
              "the hooks start a new one.", file=sys.stderr)
        return 1
    if args.json:
        for row in rows:
            print(json.dumps(row))  # ASCII only: a control or direction character of a tool's text stays escaped
        return 0
    if not counts and others:
        print(f"No decisions for {args.harness} in the last {span}; {others} for "
              f"{'another harness' if others == 1 else 'other harnesses'} ({path}). "
              "`intentshield log` without --harness lists them.")
        return 0
    if not counts:
        print(f"No decisions recorded in the last {span} ({path}). {how}")
        return 0
    print("\n".join(_summary(counts, span, path, refused, rules)))
    if rows:
        print()
    for row in rows:
        print("\n".join(_line(row)))
    if ways := _ways(rows):
        print("\n" + "\n".join(ways))
    if total > len(rows):
        print(f"... and {total - len(rows)} more; -n {total} lists them all.")
    elif not rows:
        print("  Nothing was asked about or refused." + ("" if args.all else " --all lists the calls that were allowed."))
    return 0
