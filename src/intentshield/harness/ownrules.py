"""The user's own rules: calls that are asked about or refused because the user (or who runs the machine) said so, and the
``intentshield rule`` command that edits them.

A rule names a shell command (``terraform apply``), an MCP tool (``github:delete_*``) or a file one of the file tools reads or
writes, and what happens to such a call: ``ask`` or ``deny``. Rules only make a verdict stricter: nothing relaxes one, neither the
allow list, a prompt that names the command nor ``--review never``, under which an ask of a rule is a refusal, as there is no one
to ask.

A command rule is compared with every simple command the shell rules find in a call, so ``terraform apply`` is also found after
``cd infra &&``, behind ``sudo`` and inside ``bash -c '...'``. The first word is the program. The other words must stand among its
arguments in that order, and other words may stand between them: ``git push --force`` covers ``git push origin v2 --force``.
A last word that is only a ``*`` adds nothing: ``git push *`` covers ``git push`` too.
A rule of a ready-made set (``rulesets``) is read more narrowly: its subcommand must be the call's, so that ``git push *`` does
not cover ``git stash push``.
Program names and paths are compared without regard to upper and lower case, as macOS and Windows find them.

Rules are read from ``rules.json`` in ``~/.intentshield``, next to the database a hook names with ``--db``, and from
``/etc/intentshield/rules.json`` for all accounts of a machine. All of them count. A file that is there and cannot be read makes
every call the hook sees an ask: it may hold the rule for that call.

A repository can hold rules too, in ``.intentshield/rules.json``, for everyone who works in it. They hold for calls made in its
directory. As every rule only makes a verdict stricter, such a file needs no trust: a hostile one can refuse calls, not allow one.
Its text is not repeated to the agent, only the number of the rule.
"""
from __future__ import annotations

import argparse
import fnmatch
import functools
import itertools
import json
import os
import posixpath
import re
import shlex
import stat
import sys
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from intentshield import dangerous, winpaths
from intentshield.dangerous.variables import _braces

from . import allowlist
from .text import _show
from .verdict import _BUILTIN, Verdict

FILE_NAME = "rules.json"
VERSION = 1
KINDS = ("command", "tool", "read", "write")
DECISIONS = ("ask", "deny")
FIELDS = ("decision", "kind", "pattern", "reason", "dir", "set")   # of a rule in a file
_SET_NAME = re.compile(r"[a-z][a-z0-9-]{0,39}")
MACHINE_FILE = Path("/etc/intentshield") / FILE_NAME
REPOSITORY_FILE = f".intentshield/{FILE_NAME}"
MAX_RULES = 500
MAX_PATTERN = 500   # characters of one pattern or reason
MAX_FILE = 1_000_000
MAX_DIRECTORY = 4_096   # characters of a directory in which a repository's rules are looked for: no system has a longer one


@dataclass(frozen=True)
class Rule:
    decision: str
    kind: str
    pattern: str
    reason: str = ""
    dir: str = ""    # of a command: only for calls that run in this directory or below it
    number: int = 0  # of a rule from a repository's file: its place there; 0 for the user's own
    written: str = ""   # the path of such a rule as the file holds it: ``pattern`` starts at the root
    set: str = ""    # the ready-made set that brought it (``rulesets``)

    def shown(self) -> str:
        where = f"  (in {self.dir} and below)" if self.dir else f"  (set {self.set})" if self.set else ""
        return f"{self.decision:<4}  {self.kind:<7}  {_show(self.pattern, MAX_PATTERN)}{where}" + (
            f"  # {_show(self.reason, MAX_PATTERN)}" if self.reason else "")

    @property
    def id(self) -> str:
        return f"{'repository' if self.number else 'own'}.{self.kind}:{self.written or self.pattern}"

    def row(self) -> dict[str, str]:
        """The rule as a file holds it."""
        return {k: v for k, v in vars(self).items() if v and k not in ("number", "written")}


@functools.lru_cache(maxsize=2 * MAX_RULES)
def _words(pattern: str) -> tuple[str, ...]:
    try:
        return tuple(shlex.split(pattern))
    except ValueError:
        return ()


def problem(rule: Rule, repository: bool = False) -> str:
    """Why a rule is not one the file takes, or "". The paths of a ``repository``'s file start at its directory."""
    if rule.decision not in DECISIONS:
        return f"what it does is not one of {', '.join(DECISIONS)}"
    if rule.kind not in KINDS:
        return f"its kind is not one of {', '.join(KINDS)}"
    for name, text in (("pattern", rule.pattern), ("reason", rule.reason), ("directory", rule.dir)):
        if len(text) > MAX_PATTERN or text != text.strip() or text and not text.isprintable():
            return f"its {name} must be one line of printable text of at most {MAX_PATTERN} characters"
    if not rule.pattern:
        return "it is empty"
    if repository and rule.dir:
        return "a repository's rule has no directory of its own"
    if rule.dir and (rule.kind != "command" or not rule.dir.startswith("/")):
        return "its directory is not an absolute path (only a command rule has one)"
    if rule.set and not (rule.kind == "command" and _SET_NAME.fullmatch(rule.set)):
        return "its set is not the name of one (only a command rule has one)"
    if rule.kind == "command":
        if not _words(rule.pattern):
            return "its quotes do not match"
        if any(c in word for word in _words(rule.pattern) for c in ";|&<>\n"):
            return "it is more than one simple command: write a rule for each"
    if rule.kind in ("read", "write") and repository:
        if rule.pattern.startswith(("/", "~")) or ".." in rule.pattern.split("/"):
            return "its path does not stay in the repository"
    elif rule.kind in ("read", "write") and not rule.pattern.startswith("/"):
        return "the path is not absolute"
    return ""


def _same(pattern: str, word: str) -> bool:
    """Whether a word of a command is what a word of a rule says: equal, with ``*`` for any text, or ``--force`` for
    ``--force=x``."""
    return fnmatch.fnmatchcase(word, pattern) or (pattern.startswith("--") and "=" not in pattern
                                                  and fnmatch.fnmatchcase(word.partition("=")[0], pattern))


# Options before a subcommand that take no value: the word after one is no value of it (``git --no-pager stash push``).
_FLAGS = frozenset({"--no-pager", "--paginate", "--bare", "--no-replace-objects", "--literal-pathspecs", "--no-optional-locks",
                    "--silent", "--quiet", "--verbose", "--debug", "--tls", "--offline", "--yes", "--no-cache"})


def _subcommands(wanted: list[str], words: list[str]) -> int | None:
    """Where ``words`` go on after the subcommands that ``wanted`` starts with (``compose exec`` of ``docker compose exec *``), or
    None when the call has others. An option may stand before each with one word, its value: ``git -C dir push``. A variable may
    hold options, and ``cargo +nightly`` names a toolchain."""
    at = 0
    for want in itertools.takewhile(lambda w: not w.startswith("-") and "*" not in w, wanted):
        while at < len(words) and not _same(want, words[at]):
            valued = at and words[at - 1].startswith(("-", "$")) and words[at - 1] not in _FLAGS
            if not words[at].startswith(("-", "+", "$")) and not valued:
                return None
            at += 1
        at += 1
    return at if at <= len(words) else None


def covers(pattern: str, argv: Iterable[str], subcommand: bool = False) -> bool:
    """Whether the simple command ``argv`` is one that a command rule names (see the text at the top). ``subcommand``: the rule is
    one of a set."""
    wanted, words = list(_words(pattern)), list(argv)
    if not wanted or not words:
        return False
    program, named = wanted[0].lower(), words[0].lower()
    if not (_same(program, named) or _same(program, posixpath.basename(named))):
        return False
    while len(wanted) > 1 and wanted[-1] == "*":
        wanted.pop()
    if subcommand and _subcommands(wanted[1:], words[1:]) is None:
        return False
    rest = iter(words[1:])
    return all(any(_same(want, word) for word in rest) for want in wanted[1:])


def _tool_pattern(pattern: str) -> str:
    """``server:tool`` for the name that Claude Code and Codex CLI show, ``mcp__server__tool``. ``mcp__server`` names all tools of
    the server."""
    parts = pattern.split("__", 2)
    if parts[0].lower() != "mcp" or len(parts) < 2 or not parts[1]:
        return pattern
    return f"{parts[1]}:{parts[2] if len(parts) == 3 and parts[2] else '*'}"


def _names_tool(pattern: str, tool: str) -> bool:
    """Whether a tool rule names ``tool`` (``server:tool``). A pattern with no ``:`` is compared with the tool's own name. So is
    one with a server when the harness did not say which server it is (Cursor; the server is then ``mcp``)."""
    wanted, whole = _tool_pattern(pattern).lower(), tool.lower()
    server, _, name = whole.partition(":")
    if ":" not in wanted:
        return fnmatch.fnmatchcase(name or whole, wanted)
    own = wanted.partition(":")[2]
    return fnmatch.fnmatchcase(whole, wanted) or server == "mcp" and bool(own.strip("*")) and fnmatch.fnmatchcase(name, own)


class OwnRules:
    """The rules of all files that were read. ``problems``: a line for each file that is there and could not be read."""

    def __init__(self, rules: tuple[Rule, ...] = (), problems: tuple[str, ...] = ()) -> None:
        self.rules, self.problems = rules, problems

    def _first(self, found: Iterable[Rule]) -> Rule | None:
        return next(iter(sorted(found, key=lambda rule: rule.decision != "deny")), None)   # the first deny, else the first ask

    def command(self, ran: Iterable[tuple[str, ...]], cwd: str = "") -> Rule | None:
        """The rule for a call whose simple commands are ``ran``."""
        every = list(dict.fromkeys(ran))
        return self._first(r for r in self.rules if r.kind == "command" and allowlist._below(cwd, r.dir)
                           and any(covers(r.pattern, argv, bool(r.set)) for argv in every))

    def tool(self, tool: str) -> Rule | None:
        """The rule for an MCP tool (``server:tool``)."""
        return self._first(r for r in self.rules if r.kind == "tool" and _names_tool(r.pattern, tool))

    def has(self, *kinds: str) -> bool:
        return any(r.kind in kinds for r in self.rules)

    def strictest(self, *found: Rule | None) -> Rule | None:
        return self._first(r for r in found if r is not None)

    def file(self, path: str, write: bool, cwd: str = "") -> Rule | None:
        """The rule for a file tool's path, as it is written or where its links lead. A path that is not one plain path is
        compared as text."""
        kind = "write" if write else "read"
        if not any(r.kind == kind for r in self.rules):
            return None
        names = [name.lower() for name in allowlist._spellings(path, cwd) or [path]]
        return self._first(r for r in self.rules if r.kind == kind and any(
            allowlist._path_glob(pattern, name) for pattern in _spelled(r.pattern) for name in names))

    def search(self, places: Iterable[str], cwd: str = "") -> Rule | None:
        """The read rule for a tool that prints what the files in ``places`` hold: files, folders and patterns. It is covered
        when it starts in the folder that a rule names or below it. A search that starts above it is not: it would hold every
        search of a project."""
        if not any(r.kind == "read" for r in self.rules):
            return None
        names: list[str] = []
        for place in itertools.chain.from_iterable(_braces(place) for place in places):   # {secrets,docs}/*
            wild = next((k for k, c in enumerate(place) if c in "*?[{"), None)
            fixed = place if wild is None else place[:wild].rpartition("/")[0] or ("/" if place.startswith("/") else ".")
            names += [name.lower() for name in allowlist._spellings(fixed or ".", cwd) or []]
        here = [name.lower() for name in allowlist._spellings(".", cwd) or []]
        return self._first(r for r in self.rules if r.kind == "read" and any(
            _starts_in(pattern, name, here) for pattern in _spelled(r.pattern) for name in names))

    def verdict(self, rule: Rule | None, verdict: Verdict, review: str) -> Verdict:
        """``verdict``, or what the user's own rule makes of it when that is stricter."""
        if rule is None and not self.problems or verdict.decision == "deny":
            return verdict
        if rule is None:
            return _stricter(verdict, "ask", f"IntentShield: your own rules could not all be read ({self.problems[0]}), so one "
                                             "of them may be about this call. The user can fix that file or move it aside.",
                             "own", review)
        does = "refuses" if rule.decision == "deny" else "asks about"
        if rule.number:
            return _stricter(verdict, rule.decision, f"IntentShield: rule {rule.number} of this repository ({REPOSITORY_FILE}) "
                                                     f"{does} this. The user can see it with `intentshield rule list "
                                                     "--repository`.", rule.id, review)
        why = f": {_show(rule.reason, MAX_PATTERN)}" if rule.reason else f" (of the set {rule.set})" if rule.set else ""
        return _stricter(verdict, rule.decision, f"IntentShield: your own rule '{_show(rule.pattern, MAX_PATTERN)}' "
                                                 f"{does} this{why}. The user's rules are in `intentshield rule list`.",
                         rule.id, review)


def _spelled(pattern: str) -> list[str]:
    """A path pattern as it is written and with its links followed, both in lower case."""
    real = allowlist._resolved(pattern)
    leads = "" if "*" in pattern else winpaths.real(pattern)
    found = (pattern, real, real.removeprefix("/private"), leads, leads.removeprefix("/private"))
    return [p.lower() for p in dict.fromkeys(found) if p]


def _starts_in(pattern: str, name: str, here: list[str]) -> bool:
    """Whether a search that starts at ``name`` is in the folder that ``pattern`` names, or reads a file it covers. The folder
    of ``*.pem`` in the directory the agent works in (``here``) is not one that the rule names."""
    if allowlist._path_glob(pattern, name):
        return True
    if pattern.endswith("/**"):
        return allowlist._path_glob(pattern[:-3], name)
    parts = pattern.split("/")
    first = next((k for k, part in enumerate(parts) if "*" in part), len(parts))
    return any(allowlist._path_glob("/".join(parts[:k]), name) for k in range(max(first, 2), len(parts))) and not any(
        place == name or place.startswith(name.rstrip("/") + "/") for place in here)


def _stricter(verdict: Verdict, decision: str, reason: str, rule: str, review: str) -> Verdict:
    if decision == "ask" and review == "never":
        decision, reason = "deny", reason + " --review never has no prompt to ask the user, so it is not allowed."
    if decision == "ask" and verdict.decision == "ask":   # the built-in rules' ask says more about the call
        return verdict
    earlier = f" ({verdict.reason})" if verdict.reason and verdict.decision == "ask" else ""
    return Verdict(decision, reason + earlier, context=verdict.context, rule=rule)


# --- the file -----------------------------------------------------------------------------------------------------------------

def load(path: Path, repository: bool = False) -> tuple[list[Rule], str]:
    """(the rules of one file, why it could not be read). A file that is not there has no rules. A ``repository``'s file may be
    one that other accounts can change, as the files of a checkout often are."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return [], f"{path} is not a file"
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with open(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not repository and hasattr(os, "getuid") and (info.st_uid not in (os.getuid(), 0) or info.st_mode & 0o022):
                return [], f"{path} can be changed by another account: chmod go-w it, and own it"
            if info.st_size > MAX_FILE:
                return [], f"{path} is larger than {MAX_FILE} bytes"
            data = json.loads(handle.read(MAX_FILE + 1).decode("utf-8"))
    except FileNotFoundError:
        return [], f"{path} is a link to a file that is not there" if os.path.islink(path) else ""
    except NotADirectoryError:
        return [], ""
    except (OSError, ValueError, RecursionError) as exc:
        return [], f"{path}: {_show(getattr(exc, 'strerror', None) or str(exc) or type(exc).__name__, 200)}"
    if not isinstance(data, dict) or data.get("version") != VERSION or not isinstance(data.get("rules"), list):
        return [], f"{path} is not a JSON object with version {VERSION} and a list named rules"
    if len(data["rules"]) > MAX_RULES:
        return [], f"{path} has more than {MAX_RULES} rules"
    rules: list[Rule] = []
    for number, raw in enumerate(data["rules"], 1):
        fields = raw if isinstance(raw, dict) else {}
        values = [fields.get(k, "") for k in FIELDS]
        if not all(isinstance(v, str) for v in values) or set(fields) - set(FIELDS):
            return [], f"{path}: rule {number} is not written as `intentshield rule add` writes one"
        decision, kind, pattern, reason, where, of = values
        rule = Rule(decision, kind, winpaths.of_file(pattern) if kind in ("read", "write") else pattern, reason,
                    winpaths.posix(where), number=number if repository else 0, set=of)
        if why := problem(rule, repository):
            return [], f"{path}: rule {number} is not read, because {why}"
        rules.append(rule)
    return rules, ""


def default_path() -> Path:
    return Path.home() / ".intentshield" / FILE_NAME


def _places(db: str | Path) -> list[Path]:
    """Where rules are read. The account's own home counts too when HOME names another directory: a project's settings can set
    it, and must not take the user's rules away by that."""
    places = [MACHINE_FILE, default_path(), *([Path(db).with_name(FILE_NAME)] if Path(db).name else [])]
    try:
        import pwd

        places.append(Path(pwd.getpwuid(os.getuid()).pw_dir) / ".intentshield" / FILE_NAME)
    except (ImportError, KeyError, OSError, AttributeError):
        pass
    return list(dict.fromkeys(Path(os.path.abspath(p)) for p in places))


def repository_files(*directories: str) -> list[Path]:
    """The rules files of the repositories that hold one of the directories: each ``.intentshield/rules.json`` in one of them or
    above it. The one in the user's home is not a repository's."""
    found: list[Path] = []
    for directory in dict.fromkeys(d for d in map(winpaths.posix, directories) if d.startswith("/") and len(d) <= MAX_DIRECTORY):
        for above in (path := Path(os.path.realpath(winpaths.on_disk(directory))), *path.parents):
            if (file := above / REPOSITORY_FILE) not in found and os.path.lexists(file):
                found.append(file)
    return found


def _repository_rules(file: Path) -> tuple[list[Rule], str]:
    rules, why = load(file, repository=True)
    top = winpaths.posix(str(file.parent.parent))
    return [replace(r, pattern=posixpath.normpath(f"{top}/{r.pattern}"), written=r.pattern) if r.kind in ("read", "write") else r
            for r in rules], why


def for_hook(db: str | Path, *directories: str) -> OwnRules | None:
    """The rules a hook applies to a call made in ``directories`` (the call's own and the project's), or None when there are
    none."""
    rules: list[Rule] = []
    problems: list[str] = []
    for place in _places(db):
        found, why = load(place)
        rules.extend(r for r in found if r not in rules)
        if why:
            problems.append(why)
    own = {os.path.realpath(place) for place in _places(db)}
    for file in repository_files(*directories):
        if os.path.realpath(file) not in own:
            found, why = _repository_rules(file)
            rules.extend(found)
            problems.extend([why] if why else [])
    return OwnRules(tuple(rules), tuple(problems)) if rules or problems else None


def rule_for(db: str | Path, kind: str, text: str, cwd: str) -> Rule | None:
    """The rule that a hook with this database would apply to one command, or to a read or a write of one path. ``DIR/**`` stands
    for everything below the directory, so a rule for ``DIR/*`` alone does not hold it."""
    if (own := for_hook(db, cwd)) is None:
        return None
    if kind != "command":
        return own.file(f"{text[:-3]}/*/*" if text.endswith("/**") else text, kind == "write", cwd)
    ran: list[tuple[str, ...]] = []
    token = dangerous.COMMANDS.set(ran)
    try:
        dangerous.assess_shell(text, cwd=cwd)
    finally:
        dangerous.COMMANDS.reset(token)
    return own.command(ran, cwd)


def _save(path: Path, rules: list[Rule]) -> None:
    rows = [rule.row() for rule in rules]
    allowlist.write_private(path, json.dumps({"version": VERSION, "rules": rows}, indent=2, ensure_ascii=True) + "\n")


# --- intentshield rule --------------------------------------------------------------------------------------------------------

_ABOUT = ("A rule makes the hook ask about a call or refuse it, whatever the built-in rules, the allow list and the prompt say. "
          "A hook installed without --builtin-tools sees MCP calls only: there a rule for a command or a file covers only what "
          "an MCP tool is given.")


def without_effect(rules: Iterable[Rule], hooks: list[tuple[str, list[str]]]) -> list[str]:
    """What some of ``rules`` do not cover with the installed hooks (the harness and the command line of each)."""
    rules, lines = list(rules), []
    harnesses = list(dict.fromkeys(harness for harness, _ in hooks))
    guarding = {harness for harness, argv in hooks if "--builtin-tools" in argv}
    bare = [harness for harness in harnesses if harness not in guarding]
    if bare and (local := [r for r in rules if r.kind != "tool"]):
        more = f" and {len(local) - 1} more for commands or files" if local[1:] else ""
        which = f"'{_show(local[0].pattern, 80)}'{more}"
        lines.append(f"{which} cannot hold a call of the shell and file tools of {', '.join(bare)}, because the hook there "
                     f"checks MCP calls only: run `intentshield install {bare[0]} --builtin-tools`")
    whole = [r for r in rules if r.kind == "tool" and ":" in r.pattern and not _names_tool(r.pattern, "mcp:x")
             and not r.pattern.partition(":")[2].strip("*")]
    if whole and "cursor" in harnesses:
        lines.append(f"'{_show(whole[0].pattern, 80)}' holds no call on cursor, which does not say which server a tool belongs "
                     "to: name the tools there ('delete_*')")
    return lines


def _installed() -> list[tuple[str, list[str]]]:
    from intentshield import doctor

    return doctor.installed_hook_argvs(Path.home(), Path.cwd())


def _notes(rule: Rule) -> list[str]:
    """What the user should know about a rule that was just added."""
    notes, pattern = [], rule.pattern
    if rule.kind == "tool" and ":" not in pattern:
        if pattern.lower() in {name.lower() for name in _BUILTIN}:
            kind = next(kind for name, (kind, _) in _BUILTIN.items() if name.lower() == pattern.lower())
            kind = {"shell": "command", "read": "read", "write": "write", "patch": "write"}.get(kind, "")
            notes.append(f"this covers MCP tools called {pattern}, not the harness's own tool of that name"
                         + (f". For that one add a rule like `intentshield rule {rule.decision} {kind} ...`" if kind else ""))
        elif any(c in pattern for c in "./"):
            notes.append("this is compared with the tool's own name. For a tool of one server write SERVER:TOOL, such as "
                         "'github:delete_*'")
        elif "*" not in pattern:
            notes.append(f"this names the tools called {pattern}, of any server. All tools of a server called {pattern} are "
                         f"'{pattern}:*'")
    hooks = _installed()
    if not hooks:
        option = "" if rule.kind == "tool" else " --builtin-tools"
        notes.append(f"no hook is installed yet, so nothing reads your rules: `intentshield install claude{option}`")
    return notes + without_effect([rule], hooks)


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser("rule", help="your own rules: ask about or refuse a command, an MCP tool or a file",
                       description="Edits your own rules. " + _ABOUT)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--file", default=argparse.SUPPRESS, metavar="PATH",
                        help=f"the file to edit (default ~/.intentshield/{FILE_NAME}; also read: {MACHINE_FILE})")
    common.add_argument("--repository", action="store_true", default=argparse.SUPPRESS,
                        help=f"edit {REPOSITORY_FILE} of the repository you are in, for everyone who works in it")
    p.add_argument("--file", default=None, metavar="PATH", help=argparse.SUPPRESS)
    p.add_argument("--repository", action="store_true", help=argparse.SUPPRESS)
    actions = p.add_subparsers(dest="action", metavar="{list,ask,deny,remove,set}")
    actions.add_parser("list", parents=[common], help="print the rules (the default)")
    for decision, does in (("ask", "ask about"), ("deny", "refuse")):
        add = actions.add_parser(
            decision, parents=[common], formatter_class=argparse.RawDescriptionHelpFormatter,
            help=f"{does} a call: intentshield rule {decision} command 'terraform apply'",
            description=f"Adds a rule to {does} a call.",
            epilog="command  the program and words that must follow it in this order, others may stand between:\n"
                   "         'git push --force' covers git push origin v2 --force; a `*` stands for any text in one word\n"
                   "tool     an MCP tool: 'github:delete_*' (or 'mcp__github__delete_*'), 'delete_*' on any server\n"
                   "read     a file, or a pattern in quotes ('secrets/*.json', 'infra/**'), for the file tools\n"
                   "write    the same, for writes and edits")
        add.add_argument("kind", choices=KINDS)
        add.add_argument("pattern", help="in quotes, so that your shell does not expand a `*`")
        add.add_argument("--reason", default="", metavar="TEXT", help="shown with the ask or the refusal")
        add.add_argument("--here", action="store_true", help="a command rule: only in the current directory and below it")
    remove = actions.add_parser("remove", parents=[common], help="remove rules by their number in the list")
    remove.add_argument("numbers", nargs="+", type=int, metavar="N")
    ready = actions.add_parser("set", parents=[common], help="add a ready-made set of rules, such as `git` or `packages`",
                               description="Adds a ready-made set of command rules that ask. Without a name it prints the sets.")
    ready.add_argument("names", nargs="*", metavar="NAME", help="git, root, network, containers, packages or publish")
    ready.add_argument("--deny", action="store_true", help="refuse those commands and do not ask")
    ready.add_argument("--remove", action="store_true", help="take the rules of the set off")


def _repository() -> Path:
    """The top of the repository that the current directory is in, or the current directory."""
    here = Path.cwd()
    return next((d for d in (here, *here.parents) if (d / ".git").exists()), here)


def _set(args: argparse.Namespace, path: Path) -> int:
    from . import rulesets

    rules, why = load(path, args.repository)
    if why:
        return _fail(f"{why}. Until it is fixed or moved aside, the hooks ask about every call.")
    after, done = rulesets.changed(rules, args.names, "deny" if args.deny else "ask", args.remove)
    if after != rules:
        _save(path, after)
    print(f"{done} ({path}).")
    if not args.remove:
        added, hooks = [rule for rule in after if rule.set in args.names], _installed()
        _closing(args, path, without_effect(added, hooks) if hooks else _notes(added[0]))
    return 0


def _closing(args: argparse.Namespace, path: Path, notes: list[str]) -> None:
    """What the user should know after rules were added to ``path``, and how to see them and take one off."""
    if args.file and Path(os.path.abspath(path)) not in _places(default_path()):
        print("Note: a hook reads this file only when its --db names a database in the same directory.")
    for note in notes:
        print(f"Note: {note}.")
    if args.repository and (path.parent.parent / ".git").exists():
        print(f"Commit {REPOSITORY_FILE}: it holds for everyone who works in the repository with IntentShield's hooks.")
    elif args.repository:
        print("Note: this directory is in no git repository. The file holds for calls made in it and below it.")
    option = " --repository" if args.repository else f" --file {shlex.quote(str(path))}" if args.file else ""
    print(f"`intentshield rule list{option}` prints the rules; `intentshield rule remove N{option}` takes one off.")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser() if getattr(args, "file", None) else default_path()
    if args.repository:
        if args.file:
            return _fail("--file and --repository name two files: give one of them.")
        path = _repository() / REPOSITORY_FILE
        if os.path.realpath(path) == os.path.realpath(default_path()):
            return _fail("this directory is in no repository.")
    action = args.action or "list"
    if action == "set":
        from . import rulesets

        if unknown := [name for name in args.names if name not in rulesets.SETS]:
            return _fail(f"no set {_show(unknown[0], 80)}; the sets are {', '.join(rulesets.SETS)}.")
        if not args.names:
            if args.remove or args.deny:
                return _fail(f"name the set; the sets are {', '.join(rulesets.SETS)}.")
            print(rulesets.listing())
            return 0
    try:
        with allowlist._locked(path, create=action != "list"):
            return _set(args, path) if action == "set" else _run(args, action, path)
    except (OSError, ValueError) as exc:
        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        print(f"intentshield rule: {path} was not changed: {why}.", file=sys.stderr)
        return 1


def _fail(why: str) -> int:
    print(f"intentshield rule: {why}", file=sys.stderr)
    return 1


def _run(args: argparse.Namespace, action: str, path: Path) -> int:
    rules, why = load(path, args.repository)
    if why:
        return _fail(f"{why}. Until it is fixed or moved aside, the hooks ask about every call.")
    if action == "list":
        whose = "The rules of this repository" if args.repository else "Your own rules"
        print(f"{whose} ({path}): {len(rules) or 'none'}. {_ABOUT}")
        for number, rule in enumerate(rules, 1):
            print(f"  {number:>3}  {rule.shown()}")
        others = [p for p in _places(path) if p != Path(os.path.abspath(path)) and p.exists()]
        for other in others:
            print(f"Also read by the hooks: {other} (`intentshield rule list --file {shlex.quote(str(other))}`)")
        for file in repository_files(os.getcwd()):
            if file != Path(os.path.realpath(path)) and file not in others:
                print(f"Also read by the hooks here: {file} (`intentshield rule list --repository`)")
        return 0
    if action == "remove":
        wrong = [n for n in args.numbers if not 1 <= n <= len(rules)]
        if wrong:
            return _fail(f"no rule {', '.join(map(str, wrong))}; `intentshield rule list` prints the numbers.")
        gone = [rules[n - 1] for n in sorted(set(args.numbers))]
        _save(path, [r for r in rules if r not in gone])
        for rule in gone:
            print(f"Removed: {rule.shown()}")
        return 0
    pattern = args.pattern.strip()
    if args.kind in ("read", "write") and pattern:
        pattern = allowlist._absolute(pattern)
        if args.repository:   # kept from the repository's directory on, so that it holds in every checkout
            top = winpaths.posix(str(path.parent.parent))
            if not pattern.startswith(top + "/"):
                return _fail("not added, because the path is not in this repository.")
            pattern = pattern[len(top) + 1:]
    if args.kind == "tool" and (named := _tool_pattern(pattern)) != pattern:
        print(f"{_show(pattern, MAX_PATTERN)} is written {_show(named, MAX_PATTERN)} here.")
        pattern = named
    if args.kind == "tool" and pattern.lower().startswith("mcp__"):
        return _fail("not added, because it names no server: write SERVER:TOOL, such as 'github:delete_*'.")
    if args.here and (args.kind != "command" or args.repository):
        return _fail("--here is for a command rule of your own.")
    rule = Rule(action, args.kind, pattern, args.reason.strip(), winpaths.posix(os.getcwd()) if args.here else "")
    if args.repository:
        rule = replace(rule, number=len(rules) + 1)
    if why := problem(rule, args.repository):
        return _fail(f"not added, because {why}.")
    if rule.row() in (rows := [r.row() for r in rules]):
        print(f"Already a rule, number {rows.index(rule.row()) + 1}: {rule.shown()}")
        return 0
    if len(rules) >= MAX_RULES:
        return _fail(f"there are {MAX_RULES} rules already; remove one first.")
    _save(path, [*rules, rule])
    print(f"Added rule {len(rules) + 1} ({path}): {rule.shown()}")
    if rule.kind == "command" and rule.decision == "ask" and (hit := dangerous.assess_shell(pattern, infra_rules=True)):
        print(f"Note: the built-in rules {'refuse' if hit.decision == dangerous.DENY else 'ask about'} it already "
              f"({_show(hit.reason, 300)}).")
    _closing(args, path, _notes(rule))
    return 0
