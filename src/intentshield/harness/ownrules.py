"""The user's own rules: calls that are asked about or refused because the user (or who runs the machine) said so, and the
``intentshield rule`` command that edits them.

A rule names a shell command (``terraform apply``), an MCP tool (``github:delete_*``) or a file one of the file tools reads or
writes, and what happens to such a call: ``ask`` or ``deny``. Rules only make a verdict stricter: nothing relaxes one, neither the
allow list, a prompt that names the command nor ``--review never``, under which an ask of a rule is a refusal, as there is no one
to ask.

A command rule is compared with every simple command the shell rules find in a call, so ``terraform apply`` is also found after
``cd infra &&``, behind ``sudo`` and inside ``bash -c '...'``. The first word is the program. The other words must stand among its
arguments in that order, and other words may stand between them: ``git push --force`` covers ``git push origin v2 --force``.
Program names and paths are compared without regard to upper and lower case, as macOS and Windows find them.

Rules are read from ``rules.json`` in ``~/.intentshield``, next to the database a hook names with ``--db``, and from
``/etc/intentshield/rules.json`` for all accounts of a machine. All of them count. A file that is there and cannot be read makes
every call the hook sees an ask: it may hold the rule for that call.
"""
from __future__ import annotations

import argparse
import fnmatch
import itertools
import json
import os
import posixpath
import shlex
import stat
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from intentshield import dangerous
from intentshield.dangerous.variables import _braces

from . import allowlist
from .text import _show
from .verdict import Verdict

FILE_NAME = "rules.json"
VERSION = 1
KINDS = ("command", "tool", "read", "write")
DECISIONS = ("ask", "deny")
MACHINE_FILE = Path("/etc/intentshield") / FILE_NAME
MAX_RULES = 500
MAX_PATTERN = 500   # characters of one pattern or reason
MAX_FILE = 1_000_000


@dataclass(frozen=True)
class Rule:
    decision: str
    kind: str
    pattern: str
    reason: str = ""
    dir: str = ""    # of a command: only for calls that run in this directory or below it

    def shown(self) -> str:
        where = f"  (in {self.dir} and below)" if self.dir else ""
        return f"{self.decision:<4}  {self.kind:<7}  {_show(self.pattern, MAX_PATTERN)}{where}" + (
            f"  # {_show(self.reason, MAX_PATTERN)}" if self.reason else "")

    @property
    def id(self) -> str:
        return f"own.{self.kind}:{self.pattern}"


def _words(pattern: str) -> list[str]:
    try:
        return shlex.split(pattern)
    except ValueError:
        return []


def problem(rule: Rule) -> str:
    """Why a rule is not one the file takes, or ""."""
    if rule.decision not in DECISIONS:
        return f"what it does is not one of {', '.join(DECISIONS)}"
    if rule.kind not in KINDS:
        return f"its kind is not one of {', '.join(KINDS)}"
    for name, text in (("pattern", rule.pattern), ("reason", rule.reason), ("directory", rule.dir)):
        if len(text) > MAX_PATTERN or text != text.strip() or text and not text.isprintable():
            return f"its {name} must be one line of printable text of at most {MAX_PATTERN} characters"
    if not rule.pattern:
        return "it is empty"
    if rule.dir and (rule.kind != "command" or not rule.dir.startswith("/")):
        return "its directory is not an absolute path (only a command rule has one)"
    if rule.kind == "command":
        if not _words(rule.pattern):
            return "its quotes do not match"
        if any(c in word for word in _words(rule.pattern) for c in ";|&<>\n"):
            return "it is more than one simple command: write a rule for each"
    if rule.kind in ("read", "write") and not rule.pattern.startswith("/"):
        return "the path is not absolute"
    return ""


def _same(pattern: str, word: str) -> bool:
    """Whether a word of a command is what a word of a rule says: equal, with ``*`` for any text, or ``--force`` for
    ``--force=x``."""
    return fnmatch.fnmatchcase(word, pattern) or (pattern.startswith("--") and "=" not in pattern
                                                  and fnmatch.fnmatchcase(word.partition("=")[0], pattern))


def covers(pattern: str, argv: Iterable[str]) -> bool:
    """Whether the simple command ``argv`` is one that a command rule names (see the text at the top)."""
    wanted, words = _words(pattern), list(argv)
    if not wanted or not words:
        return False
    program, named = wanted[0].lower(), words[0].lower()
    if not (_same(program, named) or _same(program, posixpath.basename(named))):
        return False
    rest = iter(words[1:])
    return all(any(_same(want, word) for word in rest) for want in wanted[1:])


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
                           and any(covers(r.pattern, argv) for argv in every))

    def tool(self, tool: str) -> Rule | None:
        """The rule for an MCP tool (``server:tool``). A pattern with no ``:`` is compared with the tool's own name."""
        whole = tool.lower()
        return self._first(r for r in self.rules if r.kind == "tool" and fnmatch.fnmatchcase(
            whole if ":" in r.pattern else whole.partition(":")[2] or whole, r.pattern.lower()))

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
                                             "of them may be about this call.", "own", review)
        why = f": {_show(rule.reason, MAX_PATTERN)}" if rule.reason else ""
        return _stricter(verdict, rule.decision, f"IntentShield: your own rule '{_show(rule.pattern, MAX_PATTERN)}' "
                                                 f"{'refuses' if rule.decision == 'deny' else 'asks about'} this{why}.", rule.id,
                         review)


def _spelled(pattern: str) -> list[str]:
    """A path pattern as it is written and with its links followed, both in lower case."""
    real = allowlist._resolved(pattern)
    leads = "" if "*" in pattern else os.path.realpath(pattern)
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

def load(path: Path) -> tuple[list[Rule], str]:
    """(the rules of one file, why it could not be read). A file that is not there has no rules."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return [], f"{path} is not a file"
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with open(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if hasattr(os, "getuid") and (info.st_uid not in (os.getuid(), 0) or info.st_mode & 0o022):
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
        values = [fields.get(k, "") for k in ("decision", "kind", "pattern", "reason", "dir")]
        if not all(isinstance(v, str) for v in values) or set(fields) - {"decision", "kind", "pattern", "reason", "dir"}:
            return [], f"{path}: rule {number} is not written as `intentshield rule add` writes one"
        rule = Rule(*values)
        if why := problem(rule):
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


def for_hook(db: str | Path) -> OwnRules | None:
    """The rules a hook applies, or None when there are none."""
    rules: list[Rule] = []
    problems: list[str] = []
    for place in _places(db):
        found, why = load(place)
        rules.extend(r for r in found if r not in rules)
        if why:
            problems.append(why)
    return OwnRules(tuple(rules), tuple(problems)) if rules or problems else None


def _save(path: Path, rules: list[Rule]) -> None:
    rows = [{k: v for k, v in vars(rule).items() if v} for rule in rules]
    allowlist.write_private(path, json.dumps({"version": VERSION, "rules": rows}, indent=2, ensure_ascii=True) + "\n")


# --- intentshield rule --------------------------------------------------------------------------------------------------------

_ABOUT = ("A rule makes the hook ask about a call or refuse it, whatever the built-in rules, the allow list and the prompt say. "
          "Rules for commands and files need a hook installed with --builtin-tools; rules for MCP tools need no option.")


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser("rule", help="your own rules: ask about or refuse a command, an MCP tool or a file",
                       description="Edits your own rules. " + _ABOUT)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--file", default=argparse.SUPPRESS, metavar="PATH",
                        help=f"the file to edit (default ~/.intentshield/{FILE_NAME}; also read: {MACHINE_FILE})")
    p.add_argument("--file", default=None, metavar="PATH", help=argparse.SUPPRESS)
    actions = p.add_subparsers(dest="action", metavar="{list,ask,deny,remove}")
    actions.add_parser("list", parents=[common], help="print the rules (the default)")
    for decision, does in (("ask", "ask about"), ("deny", "refuse")):
        add = actions.add_parser(
            decision, parents=[common], formatter_class=argparse.RawDescriptionHelpFormatter,
            help=f"{does} a call: intentshield rule {decision} command 'terraform apply'",
            description=f"Adds a rule to {does} a call.",
            epilog="command  the program and words that must follow it in this order, others may stand between:\n"
                   "         'git push --force' covers git push origin v2 --force; a `*` stands for any text in one word\n"
                   "tool     an MCP tool: 'github:delete_*', or 'delete_*' on any server\n"
                   "read     a file, or a pattern in quotes ('secrets/*.json', 'infra/**'), for the file tools\n"
                   "write    the same, for writes and edits")
        add.add_argument("kind", choices=KINDS)
        add.add_argument("pattern", help="in quotes, so that your shell does not expand a `*`")
        add.add_argument("--reason", default="", metavar="TEXT", help="shown with the ask or the refusal")
        add.add_argument("--here", action="store_true", help="a command rule: only in the current directory and below it")
    remove = actions.add_parser("remove", parents=[common], help="remove rules by their number in the list")
    remove.add_argument("numbers", nargs="+", type=int, metavar="N")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser() if getattr(args, "file", None) else default_path()
    action = args.action or "list"
    try:
        with allowlist._locked(path, create=action != "list"):
            return _run(args, action, path)
    except (OSError, ValueError) as exc:
        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        print(f"intentshield rule: {path} was not changed: {why}.", file=sys.stderr)
        return 1


def _fail(why: str) -> int:
    print(f"intentshield rule: {why}", file=sys.stderr)
    return 1


def _run(args: argparse.Namespace, action: str, path: Path) -> int:
    rules, why = load(path)
    if why:
        return _fail(f"{why}. Until it is fixed or moved aside, the hooks ask about every call.")
    if action == "list":
        print(f"Your own rules ({path}): {len(rules) or 'none'}. {_ABOUT}")
        for number, rule in enumerate(rules, 1):
            print(f"  {number:>3}  {rule.shown()}")
        others = [p for p in _places(path) if p != Path(os.path.abspath(path)) and p.exists()]
        for other in others:
            print(f"Also read by the hooks: {other} (`intentshield rule list --file {shlex.quote(str(other))}`)")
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
    if args.here and args.kind != "command":
        return _fail("--here is for a command rule.")
    rule = Rule(action, args.kind, pattern, args.reason.strip(), os.getcwd() if args.here else "")
    if why := problem(rule):
        return _fail(f"not added, because {why}.")
    if rule in rules:
        print(f"Already a rule, number {rules.index(rule) + 1}: {rule.shown()}")
        return 0
    if len(rules) >= MAX_RULES:
        return _fail(f"there are {MAX_RULES} rules already; remove one first.")
    _save(path, [*rules, rule])
    print(f"Added rule {len(rules) + 1} ({path}): {rule.shown()}")
    if rule.kind == "command" and rule.decision == "ask" and (hit := dangerous.assess_shell(pattern, infra_rules=True)):
        print(f"Note: the built-in rules {'refuse' if hit.decision == dangerous.DENY else 'ask about'} it already "
              f"({_show(hit.reason, 300)}).")
    if args.file and Path(os.path.abspath(path)) not in _places(default_path()):
        print("Note: a hook reads this file only when its --db names a database in the same directory.")
    print("`intentshield rule list` prints the rules; `intentshield rule remove N` takes one off.")
    return 0
