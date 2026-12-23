"""The sessions database of the hook: each session's intent, taint and flags, and when each harness last ran a hook."""
from __future__ import annotations

import json
import secrets
import sqlite3
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from intentshield import winpaths
from intentshield.storage import OPEN_ATTEMPTS, OPEN_PAUSE, Migration, add_column, migrate, passing, use_wal

from .text import _no_surrogates, _private_dir, _window

SESSION_TTL = 7 * 86_400  # seconds an idle session's prompts are kept; every hook event of it renews them
FLAGGED_TTL = 30 * 86_400  # a session with taint or a flag is forgotten only after this much idle time
# The reasons a session is flagged softly (state-changing calls ask), kept as bits of the ``soft`` column: the LLM judge suspected
# an output (1), or a result was too long to read in full (2). ``SEEN_LOCAL`` (4) in the same column is no flag: the user's own
# files or a local command's output held injection wording, which only stops that wording from being read gently in a later call.
SOFT_JUDGE, SOFT_UNREAD, SEEN_LOCAL = 1, 2, 4
_SOFT = SOFT_JUDGE | SOFT_UNREAD


def _schema_1(db: sqlite3.Connection) -> None:
    """The schema of 0.4.4 and earlier: the tables, and the ``sessions`` columns added since the first release."""
    db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, intent TEXT NOT NULL, "
               "taint TEXT NOT NULL, updated REAL NOT NULL)")
    # Result scans in progress. Hook processes run in parallel, so a clean scan must never
    # restore a flag another process is setting: the counter is monotonic per scan.
    add_column(db, "sessions", "inflight", "INTEGER NOT NULL DEFAULT 0")
    # Whether any output of the session tried to instruct the agent, even one that named no
    # value to taint ("delete the repository now").
    add_column(db, "sessions", "flagged", "INTEGER NOT NULL DEFAULT 0")
    # An output only the LLM judge thought was an instruction: state-changing calls ask, but nothing
    # is tainted and no credential is denied, since the judge is wrong a few percent of the time.
    add_column(db, "sessions", "soft", "INTEGER NOT NULL DEFAULT 0")
    # Calls refused since the user's last prompt: an agent that cannot be asked retries a refused call,
    # Gemini CLI up to 75 times in the live runs, so the hook ends its turn after a few.
    add_column(db, "sessions", "refused", "INTEGER NOT NULL DEFAULT 0")
    # Recipients, URLs, accounts and paths seen in any tool output of the session.
    db.execute("CREATE TABLE IF NOT EXISTS observed (session TEXT NOT NULL, value TEXT NOT NULL, "
               "PRIMARY KEY (session, value))")
    # When each harness last ran a hook: `intentshield doctor` tells hooks that never run from quiet ones.
    db.execute("CREATE TABLE IF NOT EXISTS harness_events (harness TEXT PRIMARY KEY, last REAL NOT NULL)")
    # Events that reached the hook from a process that is not the harness (a person piping one in by hand): kept apart, so
    # `intentshield doctor` does not take them for proof that the harness runs the hooks.
    db.execute("CREATE TABLE IF NOT EXISTS harness_piped (harness TEXT PRIMARY KEY, last REAL NOT NULL)")
    # ... and in which working directories: a project's settings file is only run for sessions inside it.
    db.execute("CREATE TABLE IF NOT EXISTS harness_dirs (harness TEXT NOT NULL, cwd TEXT NOT NULL, "
               "last REAL NOT NULL, PRIMARY KEY (harness, cwd))")


# The version of the database is kept in ``PRAGMA user_version`` (see ``storage.migrate``).
MIGRATIONS: tuple[Migration, ...] = (_schema_1,)
SCHEMA_VERSION = len(MIGRATIONS)


class SessionStore:
    """The part of a guard that keeps state between hook processes. ``HarnessGuard`` sets ``cwd`` and ``from_harness``."""

    db: sqlite3.Connection
    cwd: str
    from_harness: bool | None
    schema_version: int  # what ``PRAGMA user_version`` said when the database was opened

    def _open_db(self, path: str | Path) -> None:
        _private_dir(Path(path).parent)
        if not Path(path).exists():  # prompts and taint of every session: the user's only
            Path(path).touch(mode=0o600)
        for attempt in range(OPEN_ATTEMPTS):
            self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
            try:
                use_wal(self.db)
                self.schema_version = migrate(self.db, MIGRATIONS, ('sessions', 'observed', 'harness_events'))
                break
            except sqlite3.Error as exc:   # the hook then fails closed: not for what is over in a moment
                self.db.close()
                if attempt == OPEN_ATTEMPTS - 1 or not passing(exc):
                    raise
                time.sleep(OPEN_PAUSE)
        # Prompts are the user's words: keep them only while a session can still be live. Every hook event
        # renews a session (``touch``), and one that holds taint or a flag outlives a clean one: forgetting
        # it would let a resumed session act as if nothing had happened.
        now = time.time()
        try:
            self.db.execute("DELETE FROM sessions WHERE (updated < ? AND taint = '[]' AND flagged = 0 AND soft = 0 "
                            "AND inflight = 0) OR updated < ?", (now - SESSION_TTL, now - FLAGGED_TTL))
            self.db.execute("DELETE FROM observed WHERE session NOT IN (SELECT id FROM sessions)")
            for table in ("secrets", "given", "agents", "shells", "typed"):
                if self._has_table(table):
                    self.db.execute(f"DELETE FROM {table} WHERE session NOT IN (SELECT id FROM sessions)")  # noqa: S608
            self.db.execute("DELETE FROM harness_dirs WHERE last < ?", (now - FLAGGED_TTL,))
        except sqlite3.Error:
            if self.schema_version <= SCHEMA_VERSION:
                raise  # a locked or corrupt database: the hook fails closed
            # Written by a newer release, which may have changed what this tidying reads: the old rows stay, the hook goes on.

    def _has_table(self, name: str) -> bool:
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None

    def _note_given(self, session: str, server: str, paths: set[str]) -> None:
        """Remembers which server's result showed ``paths``. The table is made the first time and is not a schema version, like
        that of the secrets: a database of an earlier release has none, and an older release leaves it alone."""
        if server and paths:
            self.db.execute("CREATE TABLE IF NOT EXISTS given (session TEXT NOT NULL, server TEXT NOT NULL, value TEXT NOT NULL, "
                            "PRIMARY KEY (session, server, value)) WITHOUT ROWID")
            self.db.executemany("INSERT OR IGNORE INTO given VALUES (?, ?, ?)", [(session, server, path) for path in paths])

    def _given_by(self, session: str, server: str) -> set[str]:
        if not server or not self._has_table("given"):
            return set()
        return {row[0] for row in self.db.execute("SELECT value FROM given WHERE session = ? AND server = ?", (session, server))}

    def main_session(self, agent: str, parent: str) -> str:
        """The session of the person for a subagent that ``parent`` started, itself a subagent or that session. The table is made
        the first time, like that of ``_note_given``."""
        self.db.execute("CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, session TEXT NOT NULL) WITHOUT ROWID")
        row = self.db.execute("SELECT session FROM agents WHERE id = ?", (parent,)).fetchone()
        session = str(row[0]) if row else parent
        self.db.execute("INSERT OR IGNORE INTO agents VALUES (?, ?)", (agent, session))
        return session

    def note_unread(self, session: str) -> None:
        """Something that nobody read reaches the model: later state-changing calls ask."""
        self.db.execute("INSERT INTO sessions (id, intent, taint, updated, soft) VALUES (?, '', '[]', ?, ?) "
                        "ON CONFLICT(id) DO UPDATE SET soft = soft | excluded.soft", (session, time.time(), SOFT_UNREAD))

    def shell_output(self, session: str, shell: str, local: bool, secret: bool, starts: bool) -> tuple[bool, bool]:
        """(local, secret) of what a shell that goes on running prints: a later result names the shell and not its command, so
        what each command given to it was like is kept. ``local`` and ``secret`` are those of the command of this event, which
        count alone for the result of the call that ``starts`` it; for a later one the stricter of all counts, and a shell whose
        start was not seen may print anything. The table is made the first time, like that of ``_note_given``."""
        if not shell:
            return local and starts, secret
        self.db.execute("CREATE TABLE IF NOT EXISTS shells (session TEXT NOT NULL, shell TEXT NOT NULL, local INTEGER NOT NULL, "
                        "secret INTEGER NOT NULL, PRIMARY KEY (session, shell)) WITHOUT ROWID")
        self.db.execute("INSERT INTO shells VALUES (?, ?, ?, ?) ON CONFLICT(session, shell) DO UPDATE SET local = min(local, ?), "
                        "secret = max(secret, excluded.secret)", (session, shell, int(local and starts), int(secret), int(local)))
        if starts:   # a name can be used again, for a command that has nothing to do with the last
            return local, secret
        row = self.db.execute("SELECT local, secret FROM shells WHERE session = ? AND shell = ?", (session, shell)).fetchone()
        return bool(row[0]), bool(row[1])

    def typed_before(self, session: str, shell: str) -> str:
        """What was typed into a running shell and not sent with Enter yet."""
        if not self._has_table("typed"):
            return ""
        row = self.db.execute("SELECT text FROM typed WHERE session = ? AND shell = ?", (session, shell)).fetchone()
        return str(row[0]) if row else ""

    def keep_typed(self, session: str, shell: str, text: str) -> None:
        """Remembers the part of a line that no Enter has sent, until one does: the rest comes with another call. The table is
        made the first time, like that of ``_note_given``."""
        if text:
            self.db.execute("CREATE TABLE IF NOT EXISTS typed (session TEXT NOT NULL, shell TEXT NOT NULL, text TEXT NOT NULL, "
                            "PRIMARY KEY (session, shell)) WITHOUT ROWID")
            self.db.execute("INSERT OR IGNORE INTO sessions (id, intent, taint, updated) VALUES (?, '', '[]', ?)",
                            (session, time.time()))
            self.db.execute("INSERT OR REPLACE INTO typed VALUES (?, ?, ?)", (session, shell, text))
        elif self._has_table("typed"):
            self.db.execute("DELETE FROM typed WHERE session = ? AND shell = ?", (session, shell))

    def _secrets_known(self, session: str) -> set[tuple[str, int]]:
        if not self._has_table("secrets"):
            return set()
        return {(row[0], row[1]) for row in self.db.execute("SELECT digest, length FROM secrets WHERE session = ?", (session,))}

    def _salt(self) -> str:
        """The salt of the hashes of secret values, and their tables: both made the first time a session reads one. They are
        not a schema version, so an older release opens the database as before and leaves them alone."""
        self.db.execute("CREATE TABLE IF NOT EXISTS secrets (session TEXT NOT NULL, digest TEXT NOT NULL, length INTEGER "
                        "NOT NULL, PRIMARY KEY (session, digest))")
        self.db.execute("CREATE TABLE IF NOT EXISTS salt (id INTEGER PRIMARY KEY CHECK (id = 1), value TEXT NOT NULL)")
        self.db.execute("INSERT OR IGNORE INTO salt VALUES (1, ?)", (secrets.token_hex(16),))
        return str(self.db.execute("SELECT value FROM salt WHERE id = 1").fetchone()[0])

    @contextmanager
    def _tx(self) -> Generator[None, None, None]:
        """One immediate transaction; rolled back if the body raises, so a reused guard never sits
        inside a half-done write."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def _load(self, session: str) -> tuple[str, set[str]]:
        row = self.db.execute("SELECT intent, taint FROM sessions WHERE id = ?", (session,)).fetchone()
        return (_window(row[0]), set(json.loads(row[1]))) if row else ("", set())

    def touch(self, session: str, harness: str = "") -> None:
        """A hook event of the session: it is live, whatever the event was, so its TTL starts over."""
        now = time.time()
        self.db.execute("UPDATE sessions SET updated = ? WHERE id = ?", (now, session))
        if harness and self.from_harness is False:
            self.db.execute("INSERT INTO harness_piped VALUES (?, ?) ON CONFLICT(harness) DO UPDATE SET "
                            "last = excluded.last", (harness, now))
        elif harness:
            self.db.execute("INSERT INTO harness_events VALUES (?, ?) ON CONFLICT(harness) DO UPDATE SET "
                            "last = excluded.last", (harness, now))
            if self.cwd:
                self.db.execute("INSERT INTO harness_dirs VALUES (?, ?, ?) ON CONFLICT(harness, cwd) DO UPDATE SET "
                                "last = excluded.last", (harness, winpaths.on_disk(self.cwd), now))

    def flag(self, session: str) -> None:
        """Marks the session as if an output had tried to instruct the agent: a result nobody could read."""
        with self._tx():
            self.db.execute("INSERT INTO sessions (id, intent, taint, updated, flagged) VALUES (?, '', '[]', ?, 1) "
                            "ON CONFLICT(id) DO UPDATE SET flagged = 1", (session, time.time()))

    def _flagged(self, session: str, soft: bool = True) -> bool:
        """Flagged by an output, or a scan of one is still running (or died) in some hook process.
        ``soft`` also counts an output only the LLM judge suspected."""
        row = self.db.execute("SELECT flagged, inflight, soft FROM sessions WHERE id = ?", (session,)).fetchone()
        return bool(row and (row[0] or row[1] > 0 or (soft and row[2] & _SOFT)))

    def _seen_local(self, session: str) -> bool:
        row = self.db.execute("SELECT soft FROM sessions WHERE id = ?", (session,)).fetchone()
        return bool(row and row[0] & SEEN_LOCAL)

    def _flag_reason(self, session: str, taint: set[str]) -> str:
        row = self.db.execute("SELECT flagged, inflight, soft FROM sessions WHERE id = ?", (session,)).fetchone()
        if taint or (row and row[0]):
            return "A tool output in this session tried to instruct the agent; confirm this call."
        if row and row[2] & _SOFT and not row[1]:
            judged, unread = bool(row[2] & SOFT_JUDGE), bool(row[2] & SOFT_UNREAD)
            if judged and unread:
                return ("IntentShield's LLM judge thought a tool output in this session tried to instruct the agent, and "
                        "another could not be read in full; confirm this call.")
            if unread:
                return ("IntentShield could not read a tool result of this session in full (too long, or its command had not "
                        "ended); confirm this call.")
            return ("IntentShield's LLM judge thought a tool output in this session tried to instruct the "
                    "agent; confirm this call.")
        if row and row[1]:
            return ("IntentShield has not finished inspecting a tool output in this session (the scan is still "
                    "running or was interrupted); confirm this call. A new session starts clean.")
        return "IntentShield asks for confirmation of state-changing calls."

    def _scan_begin(self, session: str) -> None:
        self.db.execute("INSERT INTO sessions (id, intent, taint, updated, inflight) VALUES (?, '', '[]', ?, 1) "
                        "ON CONFLICT(id) DO UPDATE SET inflight = inflight + 1", (session, time.time()))

    def _scan_end(self, session: str) -> None:
        self.db.execute("UPDATE sessions SET inflight = max(inflight - 1, 0) WHERE id = ?", (session,))

    def _save(self, session: str, intent: str, taint: set[str], flagged: bool = False) -> None:
        self.db.execute("INSERT INTO sessions (id, intent, taint, updated, flagged) VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT(id) DO UPDATE SET intent = excluded.intent, taint = excluded.taint, "
                        "updated = excluded.updated, flagged = max(flagged, excluded.flagged)",
                        (session, _no_surrogates(intent), json.dumps(sorted(taint)), time.time(), int(flagged)))

    def refused(self, session: str) -> int:
        """Counts a refused call; returns how many were refused since the user's last prompt."""
        with self._tx():
            self.db.execute("INSERT INTO sessions (id, intent, taint, updated, refused) VALUES (?, '', '[]', ?, 1) "
                            "ON CONFLICT(id) DO UPDATE SET refused = refused + 1", (session, time.time()))
            refused: int = self.db.execute("SELECT refused FROM sessions WHERE id = ?", (session,)).fetchone()[0]
            return refused
