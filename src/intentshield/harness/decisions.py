"""The decision log of the hooks: one row for every call a hook checked, and the ``intentshield log`` command that reads it.

The log is ``decisions.db`` next to the session database (``~/.intentshield/hooks.db``). A row says when, in which harness
and directory, which tool, what the hook answered (allow, ask or deny) and why. The text of a call (the command, the path) is
kept only when the call was held, with credentials masked and cut short. A tool result that tried to instruct the agent
leaves a row too (warn, or replace when the hook replaced it).

With ``intentshield-hook ... --log-only`` the hook answers nothing, so the harness goes on as if no hook were installed, and
``enforced`` is false in the row: it says what the hook would have answered. Writing the log is best effort and never changes
an answer.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from intentshield import credentials, translation
from intentshield.storage import Migration, migrate

from .text import _private_dir, _show
from .verdict import _BUILTIN, Verdict

KEEP_DAYS = 30        # a row is forgotten this many days after it was written
MAX_ROWS = 50_000     # and the oldest go first when there are more than this
TARGET_CHARS = 200    # of a held call's command or path
REASON_CHARS = 600
_NAME_CHARS = 120     # of a tool name, a session id, a directory
_MASKED_CHARS = 4_000  # of a text read for credentials before it is cut: the scan is linear in it
_WRITE_TIMEOUT = 1.0  # seconds a hook waits for a locked log before it gives the row up
HELD = ("ask", "deny")
RESULT = ("warn", "replace")
RELAXED = "relaxed"   # a call the rules would have asked about, let through by an entry of the user's allow list
_COLUMNS = ("at", "harness", "session", "cwd", "event", "tool", "kind", "decision", "reason", "target", "enforced")


def _schema_1(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS decisions (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, "
               "harness TEXT NOT NULL, session TEXT NOT NULL, cwd TEXT NOT NULL, event TEXT NOT NULL, tool TEXT NOT NULL, "
               "kind TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, target TEXT NOT NULL, "
               "enforced INTEGER NOT NULL)")
    db.execute("CREATE INDEX IF NOT EXISTS decisions_at ON decisions (at)")


# The version of the database is kept in ``PRAGMA user_version`` (see ``storage.migrate``).
MIGRATIONS: tuple[Migration, ...] = (_schema_1,)
SCHEMA_VERSION = len(MIGRATIONS)


def log_path(db: str | Path) -> Path:
    """The decision log that belongs to the session database ``db``: ``decisions.db`` in the same directory."""
    return Path(db).with_name("decisions.db")


# Secrets a command line carries that have no shape of their own (``credentials`` knows the keys of providers by their
# shape): the value after a word such as password, secret or token, after ``Bearer``, and after ``-u user:`` and ``-p``.
# Every quantifier is bounded, so the scan is linear.
_NAMED_SECRET = re.compile(r"(?i)((?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|credential)[\w-]{0,40}"
                           r"['\"]?\s{0,3}[=:]\s{0,3})(\"[^\"\n]{1,300}\"|'[^'\n]{1,300}'|[^\s'\"]{1,300})")
_HEADER_SECRET = re.compile(r"(?i)(\b(?:bearer|basic)\s{1,3})([^\s'\"]{1,2000})")
_FLAG_SECRET = re.compile(r"((?:^|(?<=\s))(?:-u\s{0,3}[^\s:]{1,200}:|--password[=\s]\s{0,3}|-p(?=\S)))([^\s'\"]{1,300})")
_MASK = "[masked]"


def _kept(text: Any, limit: int) -> str:
    """``text`` as the log keeps it: credentials and the secrets a command line names masked, then cut to ``limit``
    characters."""
    text = text if isinstance(text, str) else "" if text is None else str(text)
    if len(text) > _MASKED_CHARS:
        text = text[:_MASKED_CHARS]
    try:
        masked = str(credentials._masked_text(text))
    except Exception:  # a text the scan cannot read is not kept at all
        return ""
    for pattern in (_NAMED_SECRET, _HEADER_SECRET, _FLAG_SECRET):
        masked = pattern.sub(lambda m: m[1] + (m[2] if m[2].startswith("[") and m[2].endswith("]") else _MASK), masked)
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
            self.db.execute("PRAGMA journal_mode=WAL")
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
            target: str = "", enforced: bool = True) -> None:
        self.db.execute(
            "INSERT INTO decisions (at, harness, session, cwd, event, tool, kind, decision, reason, target, enforced) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.clock(), harness, _kept(session, _NAME_CHARS), _kept(cwd, _NAME_CHARS * 4), _kept(event, _NAME_CHARS),
             _kept(tool, _NAME_CHARS), kind, decision, _kept(reason, REASON_CHARS), _kept(target, TARGET_CHARS), int(enforced)))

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
        found = self.db.execute(f"SELECT {', '.join(_COLUMNS)} FROM decisions WHERE {where} ORDER BY id DESC"
                                + (" LIMIT ?" if limit is not None else ""), [*values, *([limit] if limit is not None else [])])
        out = [dict(zip(_COLUMNS, row, strict=True)) for row in found]
        for row in out:  # the types the printer expects, whatever another writer left in a column
            for column in _COLUMNS[1:-1]:
                row[column] = row[column] if isinstance(row[column], str) else "" if row[column] is None else str(row[column])
            row["at"] = float(row["at"]) if isinstance(row["at"], (int, float)) else 0.0
            row["enforced"] = bool(row["enforced"])
        return out[::-1]

    def counts(self, since: float | None = None, harness: str | None = None) -> dict[tuple[str, bool], int]:
        """How many rows there are of each decision, enforced and not."""
        where, values = self._where(since, harness, None)
        found = self.db.execute(f"SELECT decision, enforced, count(*) FROM decisions WHERE {where} GROUP BY decision, enforced",
                                values)
        return {(decision, bool(enforced)): n for decision, enforced, n in found}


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
        return name, kind, _text(given.get(key))
    return name or "unknown", "mcp" if name.startswith("mcp") else "other", _text(given.get("command"))


def record(path: str | Path, harness: str, event: Any, reply: Any = None, *, enforced: bool = True,
           flagged: Verdict | None = None, failure: str = "", builtin_tools: bool = True,
           relaxed: tuple[str, str] | None = None) -> None:
    """Writes the row of one hook event, if it has one: a call (what ``reply`` answers, or a refusal for ``failure``, the reason
    the hook could not check it), or a result the guard flagged (``flagged``, the verdict of the scan). A call to a built-in
    tool that a hook without ``builtin_tools`` let pass was not checked, and leaves no row. A call that passed because an entry
    of the user's allow list covered the rules' ask (``relaxed``: the entry and the rules' reason) keeps its text, like a held
    one, so the user can see what the list let through. Never raises: a log that cannot be written is said on stderr and the
    hook's answer stands."""
    try:
        if not isinstance(event, dict):
            return
        name = _text(event.get("hook_event_name"))
        tool, kind, target = describe(harness, event)
        if name in translation.CALL_EVENTS or (failure and translation.looks_like_call(event)):
            decision, reason = ("deny", failure) if failure else answer(harness, reply)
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
        log = DecisionLog(path)
        try:
            log.add(harness=harness, session=str(session), cwd=_text(event.get("cwd")), event=name, tool=tool, kind=kind,
                    decision=decision, reason=reason, target=target, enforced=enforced)
        finally:
            log.close()
    except Exception as exc:  # a locked, full or unwritable log
        print(f"IntentShield could not write its decision log {path}: {type(exc).__name__}: {exc}", file=sys.stderr)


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
    p.add_argument("--db", default=os.getenv("INTENTSHIELD_HOOK_DB", str(Path.home() / ".intentshield" / "hooks.db")),
                   help="the hooks' session database; the log is decisions.db next to it (default ~/.intentshield/hooks.db)")
    p.add_argument("--since", type=_since, default=_since("7d"), metavar="SPAN",
                   help="how far back to read: 30m, 12h, 7d (default 7d; rows are kept for 30 days)")
    p.add_argument("--harness", choices=("claude", "codex", "cursor", "gemini"), default=None,
                   help="only the rows of one harness")
    p.add_argument("--all", action="store_true", help="also list the calls that were allowed (their text is not kept)")
    p.add_argument("-n", "--limit", type=_count, default=50, metavar="N", help="list the newest N rows (default 50)")
    p.add_argument("--json", action="store_true", help="print the rows as JSON, one object a line, and no summary")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _summary(counts: dict[tuple[str, bool], int], span: str, path: Path) -> list[str]:
    calls = sum(n for (decision, _), n in counts.items() if decision not in RESULT)
    lines = [f"IntentShield decisions, last {span} ({path}): {_plural(calls, 'call')} checked."]
    if counts.get(("ask", True), 0) + counts.get(("deny", True), 0) or any(enforced for _, enforced in counts):
        lines.append(f"  enforced: {counts.get(('ask', True), 0)} asked about, {counts.get(('deny', True), 0)} refused")
    if any(not enforced for _, enforced in counts):
        lines.append(f"  log-only: {counts.get(('ask', False), 0)} would have been asked about, "
                     f"{counts.get(('deny', False), 0)} would have been refused")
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
    what = "allow-listed" if row["decision"] == RELAXED else row["decision"] if row["enforced"] else f"would {row['decision']}"
    head = f"{stamp}  {row['harness']:<6}  {what:<13}  {_show(row['tool'], _NAME_CHARS)}"
    if row["target"]:
        head += f"  {_show(row['target'], TARGET_CHARS + 20)}"
    reason = row["reason"].removeprefix("IntentShield: ")
    return [head, *([f"    {_show(reason, REASON_CHARS + 20)}"] if reason else [])]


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
    if not counts:
        print(f"No decisions recorded in the last {span} ({path}). {how}")
        return 0
    print("\n".join(_summary(counts, span, path)))
    if rows:
        print()
    for row in rows:
        print("\n".join(_line(row)))
    if any(decision == "ask" for decision, _ in counts):
        print("\nTo let a command or a file that is asked about pass from now on: `intentshield allow --help`.")
    if total > len(rows):
        print(f"... and {total - len(rows)} more; -n {total} lists them all.")
    elif not rows:
        print("  Nothing was asked about or refused." + ("" if args.all else " --all lists the calls that were allowed."))
    return 0
