"""The user's allow list: calls the ``--builtin-tools`` rules ask about that the user has said may run without the ask, and the
``intentshield allow`` command that edits it.

The list is ``allow.json`` next to the session database (``~/.intentshield/allow.json``). An entry names a shell command
(``git push --force-with-lease origin *``), or a file one of the file tools may read or write. It relaxes an ask of the text
rules and nothing else: a call the rules refuse is still refused, and so is an ask that stands for more than the call's own
text: one raised because the call could not be read in full, a refusal softened because the prompt named its target, anything
about the guard's own files, and every ask of the session rules (a tool output that tried to instruct the agent, an address the
user never gave). In a session where a tool output tried to instruct the agent the list is not consulted at all.

A ``*`` in a command stands for part of one simple command: it never covers ``;``, ``&``, ``|``, a redirect, a substitution, a
parenthesis, a brace, a backslash, a ``#`` or a line break, so an entry cannot be stretched over a second command or end in a
comment. In a path it stays inside one part of the path; ``/**`` at the end means everything below a directory.

Only the user writes the list. The hook reads it from one kind of place: a directory named ``.intentshield`` given as an absolute
path, which is what the rules ask about before any tool changes it. It does not read one from a place the environment names
(a project's settings can set that), one that another account or a group may read or write, or on a platform with no file
owner to check. A list it cannot read relaxes nothing and never fails a call.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import posixpath
import re
import stat
import sys
import time
from collections.abc import Generator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from intentshield import dangerous, winpaths
from intentshield.shell.reading import _unwrapped

from .text import _private_dir, _show

FILE_NAME = "allow.json"
VERSION = 1
KINDS = ("command", "read", "write")
MAX_ENTRIES = 500      # entries read from the file
MAX_PATTERN = 2_000    # characters of one entry
MAX_FILE = 1_000_000   # bytes of the file
MAX_TEXT = 20_000      # characters of a command or path compared with the list; a longer one is not relaxed

# What a ``*`` never stands for in a command: the characters that end a simple command, start another, redirect or expand, and
# ``#``, after which the rest of the line may be a comment (``git clean * -n`` must not cover ``git clean -fdx # -n``).
_COMMAND_BREAKS = re.compile(r"[;&|<>()$`\\\n\r{}#]")
_PATH_BREAKS = re.compile("/")
# Programs that run the command their arguments spell: a star after one covers any command it runs.
_RUNNERS = frozenset({"sudo", "doas", "env", "ssh", "bash", "sh", "zsh", "dash", "ksh", "eval", "exec", "xargs", "nohup", "time",
                      "timeout", "nice", "command", "watch", "su", "docker", "kubectl"})
_ENV_DB = "INTENTSHIELD_HOOK_DB"


@dataclass(frozen=True)
class Entry:
    kind: str
    pattern: str
    dir: str = ""      # of a command: the call must run in this directory or below it ("" is anywhere)
    real: str = ""     # of a path: the pattern with its directory's links resolved when the entry was added, if that differs
    added: float = 0.0

    def shown(self) -> str:
        where = f"  (in {self.dir} and below)" if self.dir else "  (in any directory)" if self.kind == "command" else ""
        return f"{self.kind:<7}  {_show(self.pattern, MAX_PATTERN)}{where}"


def _glob(pattern: str, text: str, breaks: re.Pattern[str]) -> bool:
    """Whether ``text`` is ``pattern``, where each ``*`` of the pattern stands for any run of characters in which ``breaks``
    (one character class) finds nothing. Linear: each piece between two ``*`` is taken at its first place, which is right
    whenever any place is (a later place only adds to what the ``*`` before it must cover)."""
    pieces = pattern.split("*")
    if len(pieces) == 1:
        return text == pattern
    first, last = pieces[0], pieces[-1]
    if len(text) < len(first) + len(last) or not text.startswith(first) or not text.endswith(last):
        return False
    at, end = len(first), len(text) - len(last)
    for piece in pieces[1:-1]:
        if not piece:
            continue
        found = text.find(piece, at, end)
        if found < 0 or breaks.search(text, at, found):
            return False
        at = found + len(piece)
    return not breaks.search(text, at, end)


def _path_glob(pattern: str, path: str) -> bool:
    if pattern.endswith("/**"):   # everything below the directory
        base = pattern[:-3]
        depth = base.count("/") + 1
        parts = path.split("/")
        return len(parts) > depth and _glob(base, "/".join(parts[:depth]), _PATH_BREAKS)
    return _glob(pattern, path, _PATH_BREAKS)


def _fixed_dir(pattern: str) -> str | None:
    """The directory a path pattern names before its first part with a ``*``, or None when it has none (one file)."""
    parts = pattern.split("/")
    first = next((k for k, part in enumerate(parts) if "*" in part), None)
    return None if first is None else "/".join(parts[:first]) or "/"


def _too_wide(fixed: str) -> bool:
    """A pattern whose ``*`` starts at the root, at the home directory or above it reaches every dot-file of the home."""
    homes = {posixpath.normpath(winpaths.home()), winpaths.real(winpaths.home())}
    return fixed == "/" or any(home == fixed or home.startswith(fixed.rstrip("/") + "/") for home in homes)


def problem(kind: str, pattern: Any, where: Any = "") -> str:
    """Why an entry is not one the list takes, or "". The same check reads the file, so an entry written by hand that breaks a
    rule here is skipped, never obeyed."""
    if kind not in KINDS:
        return f"its kind is not one of {', '.join(KINDS)}"
    if not isinstance(pattern, str) or not pattern.strip():
        return "it is empty"
    if len(pattern) > MAX_PATTERN:
        return f"it is longer than {MAX_PATTERN} characters"
    if pattern != pattern.strip() or not pattern.isprintable():
        return "it must be one line of printable text with no space at either end"
    if not isinstance(where, str) or (where and (kind != "command" or not where.startswith("/") or not where.isprintable())):
        return "its directory is not an absolute path"
    if kind == "command":
        if "*" in pattern.split()[0]:
            return "its first word, the program, must be written out (a `*` may stand for arguments only)"
        return ""
    if not pattern.startswith("/"):
        return "the path is not absolute"
    body = pattern[:-3] if pattern.endswith("/**") else pattern
    if "**" in body:
        return "`**` is read only as `/**` at the end (everything below a directory)"
    if not body or posixpath.normpath(body) != body or body.startswith("//"):
        return "the path is not in its plain form (no `..`, `.` or doubled or trailing slash)"
    fixed = body if pattern.endswith("/**") and "*" not in body else _fixed_dir(body)
    if fixed is not None and _too_wide(fixed):
        return (f"its `*` reaches everything in {fixed}, the home directory included; name a directory below your home "
                "directory, or one file")
    return ""


def _command_text(command: str) -> str:
    """The command as an entry is compared with it: without the space around it and without a plain ``bash -lc '...'`` wrapper
    (how Codex sends every command)."""
    return _unwrapped(command.strip()).strip()


def _below(cwd: str, where: str) -> bool:
    if not where:
        return True
    cwd = winpaths.posix(cwd)
    if not cwd.startswith("/"):
        return False
    here, top = winpaths.real(cwd), winpaths.real(where)
    return here == top or here.startswith(top.rstrip("/") + "/")


def _spellings(path: str, cwd: str) -> list[str] | None:
    """The absolute paths a file tool's ``path`` names: as it is written (read from ``cwd`` when relative), and where a link on
    the way leads. None when it is not one plain path (a pattern, several lines, a relative path with no directory to read it
    from): such a call is not relaxed."""
    if not path or len(path) > MAX_TEXT or any(c in path for c in "*?[\n\r\x00"):
        return None
    path, cwd = winpaths.of_file(path), winpaths.posix(cwd)
    if path == "~" or path.startswith("~/"):
        path = winpaths.home() + path[1:]
    elif path.startswith("~"):
        return None
    if not path.startswith("/"):
        if not cwd.startswith("/"):
            return None
        path = posixpath.join(cwd, path)
    out = [posixpath.normpath(path)]
    real = dangerous.links.real_path(path, cwd)
    if real is not None:
        out.append(real)
    return out


class AllowList:
    """The entries of one file. A file that cannot be read in full as this release writes it (missing, not the user's own,
    damaged, from a newer release) gives no entries and says why in ``problem``; an entry that breaks a rule is skipped and
    counted in ``skipped``."""

    def __init__(self, entries: tuple[Entry, ...] = (), problem: str = "", skipped: int = 0, path: Path | None = None) -> None:
        self.entries, self.problem, self.skipped, self.path = entries, problem, skipped, path

    @classmethod
    def load(cls, path: str | Path) -> AllowList:
        path = Path(path)
        try:
            return cls._read(path)
        except FileNotFoundError:
            return cls(path=path)
        except Exception as exc:   # whatever the file holds: a list that cannot be read is no list, never a failed call
            why = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc) or type(exc).__name__
            return cls(problem=f"it cannot be read ({_show(why, 200)})", path=path)

    @classmethod
    def _read(cls, path: Path) -> AllowList:
        # Looked at before it is opened, and opened without waiting: a pipe of that name would hold the hook up for good.
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return cls(problem="it is not a plain file (a link to a list elsewhere is not followed)", path=path)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
        with open(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return cls(problem="it is not a plain file", path=path)
            if not hasattr(os, "getuid"):
                return cls(problem="this platform has no file owner to check, so a list is not read on it", path=path)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                return cls(problem="it is not yours alone (another account owns it, or its group or others may read or write "
                                   f"it): chmod 600 {path}", path=path)
            if info.st_size > MAX_FILE:
                return cls(problem=f"it is larger than {MAX_FILE} bytes", path=path)
            data = json.loads(handle.read(MAX_FILE + 1).decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            return cls(problem="it is not an allow list (a JSON object with a list named entries)", path=path)
        if data.get("version") != VERSION:
            return cls(problem=f"its version is {data.get('version')!r} and this IntentShield reads version {VERSION}", path=path)
        entries: list[Entry] = []
        skipped = 0
        for raw in data["entries"]:
            entry = _entry(raw) if len(entries) < MAX_ENTRIES else None
            if entry is None:
                skipped += 1
            elif entry not in entries:
                entries.append(entry)
        return cls(tuple(entries), skipped=skipped, path=path)

    def match(self, kind: str, text: str, cwd: str = "") -> Entry | None:
        """The entry that covers a shell command (``kind`` command) or the path of a file tool (read, write), or None. Never
        raises: a text or a list it cannot compare is not covered."""
        try:
            return self._match(kind, text, cwd)
        except Exception as exc:
            print(f"IntentShield: the allow list could not be compared with this call ({type(exc).__name__}), so nothing is "
                  "relaxed for it.", file=sys.stderr)
            return None

    def _match(self, kind: str, text: str, cwd: str) -> Entry | None:
        if not self.entries or not isinstance(text, str):
            return None
        if kind == "command":
            command = _command_text(text)
            if not command or len(command) > MAX_TEXT:
                return None
            # ``git push origin *`` also covers ``git push origin``: a star may stand for no argument at all
            return next((e for e in self.entries if e.kind == kind
                         and (_glob(e.pattern, command, _COMMAND_BREAKS) or _glob(e.pattern, command + " ", _COMMAND_BREAKS))
                         and _below(cwd, e.dir)), None)
        spellings: list[str] | None = None
        for entry in self.entries:
            if entry.kind != kind:
                continue
            if spellings is None and (spellings := _spellings(text, cwd)) is None:
                return None
            if all(_path_glob(entry.pattern, s) or bool(entry.real) and _path_glob(entry.real, s) for s in spellings):
                return entry
        return None


def _entry(raw: Any) -> Entry | None:
    if not isinstance(raw, dict):
        return None
    kind, pattern, where, real, added = (raw.get(k) for k in ("kind", "pattern", "dir", "real", "added"))
    where, real = where or "", real or ""
    if not isinstance(kind, str) or not isinstance(pattern, str) or problem(kind, pattern, where) or not isinstance(real, str):
        return None
    if real and (kind == "command" or problem(kind, real)):
        return None
    try:
        when = float(added) if isinstance(added, (int, float)) and not isinstance(added, bool) else 0.0
    except OverflowError:
        when = 0.0
    return Entry(kind, pattern, where, real, when if 0.0 <= when < 1e12 else 0.0)


def save(path: Path, entries: list[Entry]) -> None:
    rows = [{k: v for k, v in (("kind", e.kind), ("pattern", e.pattern), ("dir", e.dir), ("real", e.real), ("added", e.added))
             if v not in ("", 0.0)} for e in entries]
    body = json.dumps({"version": VERSION, "entries": rows}, indent=2, ensure_ascii=True) + "\n"
    if len(body) > MAX_FILE:   # the reader would refuse it, and the hooks would then relax nothing
        raise ValueError(f"the list would be larger than {MAX_FILE} bytes; remove an entry first")
    write_private(path, body)


def write_private(path: Path, body: str) -> None:
    """Writes the text whole, to a new file that then takes the old one's place, readable by the user alone."""
    _private_dir(path.parent)
    scratch = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    handle = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(body)
        os.replace(scratch, path)
    except BaseException:
        scratch.unlink(missing_ok=True)
        raise


# --- where a hook reads it ----------------------------------------------------------------------------------------------------

def default_path() -> Path:
    return Path.home() / ".intentshield" / FILE_NAME


def _home_moved() -> bool:
    """Whether ``HOME`` in the environment names another directory than the account's own (from the password database)."""
    try:
        import pwd

        own = pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, KeyError, OSError, AttributeError):
        return False
    home = os.environ.get("HOME", "")
    return bool(home) and bool(own) and os.path.realpath(home) != os.path.realpath(own)


def place_problem(path: Path) -> str:
    """Why a hook does not read a list at ``path``, or "". The directory must be one the rules ask about before a tool changes
    anything in it: named ``.intentshield`` and given as an absolute path (a relative one is read from the project the harness
    runs in, where a repository can put a file)."""
    if not hasattr(os, "getuid"):
        return "this platform has no file owner to check, so a list is not read on it"
    if not path.is_absolute():
        return "the hook's --db is not an absolute path, so the list would be read from the directory the harness runs in"
    if path.parent.name != ".intentshield":
        return ("its directory is not named .intentshield, and only a directory of that name is guarded against changes by "
                "the agent")
    if posixpath.basename(os.path.realpath(path.parent)) != ".intentshield":   # the rules do not guard where a link leads
        return "its directory is a link to one that is not named .intentshield, which is not guarded against changes by the agent"
    return ""


def _names_db(argv: list[str]) -> bool:
    return any(a == "--db" or a.startswith("--db=") for a in argv)


def home_problem(argv: list[str]) -> str:
    """Why a hook with the command line ``argv`` does not read ``~/.intentshield/allow.json`` when HOME in the environment is not
    the account's own home directory, or "". A hook that names its database with ``--db`` is not affected."""
    if not _names_db(argv) and _home_moved():
        return "HOME in the environment is not this account's home directory"
    return ""


def hook_path(db: str | Path, argv: list[str]) -> tuple[Path | None, str]:
    """(the list a hook reads, "") or (None, why not). The list is ``allow.json`` next to the session database, when the place
    of that database is the default or is named by ``--db`` on the hook's command line (``argv``). A place taken from the
    environment (``INTENTSHIELD_HOOK_DB``, or a ``HOME`` that is not the account's own) is not trusted with it: a project's
    settings can set the environment of a hook, and a list read from there would be the project's, not the user's."""
    if not _names_db(argv):
        if os.environ.get(_ENV_DB, "").strip():
            return None, f"{_ENV_DB} in the environment names the database (name it with --db on the hook's command line)"
        if why := home_problem(argv):
            return None, why
    path = Path(db).with_name(FILE_NAME)
    why = place_problem(path)
    return (None, why) if why else (path, "")


def for_hook(db: str | Path, argv: list[str]) -> AllowList | None:
    """The list of a hook process, or None when there is none to read. What stops it from being read is said on stderr, once
    per call, only when a list is there: a hook with no list says nothing."""
    try:
        path, why = hook_path(db, argv)
        if path is None:
            if Path(db).with_name(FILE_NAME).exists():
                print(f"IntentShield: the allow list next to {db} is not read, because {why}.", file=sys.stderr)
            return None
        found = AllowList.load(path)
    except Exception as exc:   # a place that cannot even be looked at
        print(f"IntentShield: the allow list was not read ({type(exc).__name__}: {exc}); nothing is relaxed.", file=sys.stderr)
        return None
    if found.problem:
        print(f"IntentShield: the allow list {path} is not used, because {found.problem}. Nothing is relaxed until it is "
              "fixed (`intentshield allow list` says more).", file=sys.stderr)
        return None
    return found if found.entries else None


# --- intentshield allow -------------------------------------------------------------------------------------------------------

_ABOUT = ("An entry lets a call that the --builtin-tools rules would ask about run without the ask. It never lets a call they "
          "refuse run, and it is not used in a session where a tool output tried to instruct the agent.")


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser("allow", help="let a command or a file the rules ask about pass without the ask (never one they refuse)",
                       description="Edits your allow list for the hooks' --builtin-tools rules. " + _ABOUT + " A `*` in a "
                                   "command stands for arguments of that one command (never for `;`, `|`, `&`, `$`, a redirect "
                                   "or a bracket); in a path it stays inside one part of the path, and `/**` at the end means "
                                   "everything below a directory.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--file", default=argparse.SUPPRESS, metavar="PATH",
                        help="the list to edit (default ~/.intentshield/allow.json; for a hook installed with --db, the "
                             "allow.json next to that database)")
    p.add_argument("--file", default=None, metavar="PATH", help=argparse.SUPPRESS)
    actions = p.add_subparsers(dest="action", metavar="{list,command,read,write,remove}")
    actions.add_parser("list", parents=[common], help="print the entries (the default)")
    command = actions.add_parser("command", parents=[common], help="allow a shell command: intentshield allow command 'git push "
                                                                   "--force-with-lease origin *'")
    command.add_argument("pattern", help="the command as the agent writes it; quote it, so your shell does not expand the `*`")
    command.add_argument("--everywhere", action="store_true",
                         help="in any directory (default: only for calls that run in the current directory or below it)")
    for kind, verb, example in (("read", "read", ".env"), ("write", "write or edit", "'.github/workflows/*.yml'")):
        action = actions.add_parser(kind, parents=[common],
                                    help=f"allow the file tools to {verb} a file: intentshield allow {kind} {example}")
        action.add_argument("path", help="a file, or a pattern in quotes; a relative one is read from the current directory")
    remove = actions.add_parser("remove", parents=[common], help="remove entries by their number in the list")
    remove.add_argument("numbers", nargs="+", type=int, metavar="N")


def _absolute(path: str) -> str:
    """A path as the list keeps it: ``~`` and a relative path made absolute, in its plain form, with a ``/**`` at the end
    kept."""
    path = winpaths.of_file(path)
    tail = "/**" if path.endswith("/**") and len(path) > 3 else ""
    body = path[:-3] if tail else path
    if body == "~" or body.startswith("~/"):
        body = winpaths.home() + body[1:]
    if not body.startswith("/"):
        body = posixpath.join(winpaths.posix(os.getcwd()), body)
    return posixpath.normpath(body) + tail


def _resolved(pattern: str) -> str:
    """``pattern`` with the links of its directory resolved (the directory before its first ``*``, or the one that holds the
    file), or "" when that is the same path. The file's own name is never resolved: an entry is for the path the user named,
    not for wherever a link put there later leads."""
    tail = "/**" if pattern.endswith("/**") else ""
    body = pattern[:-3] if tail else pattern
    fixed = body if tail and "*" not in body else _fixed_dir(body) or posixpath.dirname(body)
    try:
        real = winpaths.real(fixed)
    except (OSError, ValueError):
        return ""
    return "" if real == fixed else real.rstrip("/") + body[len(fixed.rstrip("/")):] + tail


def _effect(kind: str, pattern: str, cwd: str) -> tuple[bool, str]:
    """(whether an entry written out in full can do anything, what the rules say about it). An entry with a ``*`` is not
    judged: what it covers is not one call."""
    if "*" in pattern:
        return True, ""
    if kind == "command":
        hit = dangerous.assess_shell(pattern, cwd=cwd)
    else:
        hit = dangerous.assess_file(pattern, None, kind == "write", cwd=cwd)
    pack = ""
    if hit is None and kind == "command" and (hit := dangerous.assess_shell(pattern, cwd=cwd, infra_rules=True)):
        pack = " This is a rule about infrastructure, databases or publishing, which a hook with --no-infra-rules leaves out."
    if hit is None:
        return True, "Note: the rules do not ask about it as written, so this entry changes nothing today."
    reason = _show(hit.reason, 400) + pack
    if hit.decision == dangerous.DENY:
        return False, f"the rules refuse it ({reason}), and the allow list never lets a refused call run"
    if hit.firm or hit.limit:
        return False, f"the rules ask about it for a reason the allow list does not relax ({reason})"
    return True, f"The rules ask about it because: {reason}"


def _unread_notes(path: Path) -> list[str]:
    """Why a hook may not read the list at ``path``, as lines for the user (none when it does)."""
    notes = []
    if why := place_problem(path.absolute()):
        notes.append(f"Note: a hook does not read this file, because {why}.")
    if why := home_problem([]):
        notes.append(f"Note: {why}, so a hook with no --db on its command line does not read this list. Run the harness with "
                     f"the account's own HOME, or add `--db {path.parent / 'hooks.db'}` to the hook command in its settings "
                     "file.")
    return notes


def _print_list(found: AllowList, path: Path) -> None:
    if not found.entries:
        print(f"The allow list is empty ({path}). {_ABOUT}\n"
              "  intentshield allow command 'git push --force-with-lease origin *'\n"
              "  intentshield allow read .env\n"
              "  intentshield allow write '.github/workflows/*.yml'")
    else:
        count = len(found.entries)
        print(f"IntentShield allow list ({path}): {count} entr{'y' if count == 1 else 'ies'}. {_ABOUT}")
        for number, entry in enumerate(found.entries, 1):
            print(f"  {number:>3}  {entry.shown()}")
    if found.skipped:
        print(f"{found.skipped} entr{'y' if found.skipped == 1 else 'ies'} in the file "
              f"{'is' if found.skipped == 1 else 'are'} not read (not written as this command writes them, or past the limit of "
              f"{MAX_ENTRIES}); the next change made with this command drops them.")


@contextlib.contextmanager
def _locked(path: Path, create: bool) -> Generator[None, None, None]:
    """Holds a lock on the list's directory while one command reads, changes and writes the list, so that two commands at once
    do not lose each other's entry. Where the platform has no such lock the command runs without one."""
    if create:
        _private_dir(path.parent)
    try:
        import fcntl

        handle = os.open(path.parent, os.O_RDONLY)
    except (ImportError, OSError):
        yield
        return
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        os.close(handle)


def run(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser() if getattr(args, "file", None) else default_path()
    action = args.action or "list"
    if winpaths.WINDOWS and action not in ("list", "remove"):
        print("intentshield allow: not added, because no allow list is read on Windows: it names no file owner to check. "
              "Your own ask and deny rules (`intentshield rule`) are read.", file=sys.stderr)
        return 1
    try:
        with _locked(path, create=action != "list"):
            return _run(args, action, path)
    except (OSError, ValueError) as exc:
        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        print(f"intentshield allow: the list {path} was not changed: {why}.", file=sys.stderr)
        return 1


def _run(args: argparse.Namespace, action: str, path: Path) -> int:
    found = AllowList.load(path)
    if found.problem:
        print(f"intentshield allow: {path} is not used, because {found.problem}. The hooks relax nothing until it is fixed or "
              "moved aside.", file=sys.stderr)
        return 1
    entries = list(found.entries)
    unread = _unread_notes(path)
    if action == "list":
        _print_list(found, path)
        if found.entries:
            for line in unread:
                print(line)
        return 0
    if action == "remove":
        wrong = [n for n in args.numbers if not 1 <= n <= len(entries)]
        if wrong and not entries:
            print(f"intentshield allow: the list is empty ({path}), so there is no entry {', '.join(map(str, wrong))} to remove.",
                  file=sys.stderr)
            return 1
        if wrong:
            print(f"intentshield allow: no entry {', '.join(map(str, wrong))}; `intentshield allow list` prints the numbers "
                  f"(1 to {len(entries)}).", file=sys.stderr)
            return 1
        gone = [entries[n - 1] for n in sorted(set(args.numbers))]
        save(path, [e for e in entries if e not in gone])
        for entry in gone:
            print(f"Removed: {entry.shown()}")
        return 0
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""
    if action == "command":
        pattern, where = _command_text(args.pattern), "" if args.everywhere else cwd
        if not args.everywhere and not where:
            print("intentshield allow: the current directory cannot be read; use --everywhere.", file=sys.stderr)
            return 1
    else:
        pattern, where = _absolute(args.path.strip()) if args.path.strip() else "", ""
    if why := problem(action, pattern, where):
        print(f"intentshield allow: not added, because {why}.", file=sys.stderr)
        return 1
    if action != "command" and "*" not in pattern and _too_wide(pattern):
        print(f"intentshield allow: not added, because {pattern} is your home directory or a directory above it, and an entry "
              "without a `*` covers that one path, not the files below it. Name one file, or a directory below your home "
              "directory with `/**` at the end.", file=sys.stderr)
        return 1
    from . import ownrules

    if rule := ownrules.rule_for(path.with_name("hooks.db"), action, pattern, cwd):
        whose, option = ("a rule of this repository", " --repository") if rule.number else ("your own rule", "")
        print(f"intentshield allow: not added, because {whose} ('{_show(rule.written or rule.pattern, 400)}') "
              f"{'refuses' if rule.decision == 'deny' else 'asks about'} it, and the allow list relaxes none of those. "
              f"`intentshield rule list{option}` prints them; `intentshield rule remove N{option}` takes one off.",
              file=sys.stderr)
        return 1
    works, note = _effect(action, pattern, cwd)
    if not works:
        print(f"intentshield allow: not added, because {note}.", file=sys.stderr)
        return 1
    entry = Entry(action, pattern, where, "" if action == "command" else _resolved(pattern), round(time.time(), 3))
    same = next((n for n, e in enumerate(entries, 1) if (e.kind, e.pattern, e.dir) == (entry.kind, entry.pattern, entry.dir)), 0)
    if same:
        print(f"Already on the allow list, entry {same}: {entry.shown()}")
        return 0
    if len(entries) >= MAX_ENTRIES:
        print(f"intentshield allow: the list is full ({MAX_ENTRIES} entries); remove one first.", file=sys.stderr)
        return 1
    save(path, [*entries, entry])
    print(f"Added to the allow list ({path}), entry {len(entries) + 1}: {entry.shown()}")
    for line in (note, *_width_notes(action, pattern), *unread):
        if line:
            print(line)
    print("A call the rules refuse is still refused, and so is any call in a session where a tool output tried to instruct the "
          "agent. `intentshield allow list` prints the list; `intentshield allow remove N` takes an entry off.")
    return 0


def _width_notes(kind: str, pattern: str) -> list[str]:
    """What a command entry with a ``*`` covers beyond what its text suggests, said once when it is added."""
    if kind != "command" or "*" not in pattern:
        return []
    words = pattern.split()
    program = posixpath.basename(words[0])
    notes = []
    if words[1:] == ["*"]:
        notes.append(f"Note: this covers every `{program}` command the rules ask about.")
    if program in _RUNNERS:
        notes.append(f"Note: `{program}` runs the command its arguments spell, so the `*` covers any command it runs that the "
                     "rules ask about.")
    if not pattern.endswith("*"):
        notes.append("Note: a `*` stands for any arguments, so the words after it are not a promise about what the program does "
                     "(`--` before them turns an option into a file name).")
    return notes
