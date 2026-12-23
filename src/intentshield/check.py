"""``intentshield check``: what do the shell rules of ``--builtin-tools`` say about a command, without a hook?

    intentshield check [--no-infra-rules] [--cwd DIR] [--json] COMMAND      # COMMAND is read, never run

It reads the text of one command with ``dangerous.assess_shell``, the rules the hook applies to a shell tool call, and prints
the verdict (allow, ask or deny), the reason and two notes on an ask: whether the allow list can relax it and what
``--review never`` does with it. It follows the user's install: the options of the installed hooks (``--builtin-tools``,
``--no-infra-rules``, ``--db``, ``--review``) are read from the harness settings files the way ``doctor`` reads them, and the
allow list is applied, so a call the list lets through says so. The verdict is the hook's own (``HarnessGuard.shell``) in a clean
session: the text rules, the session rules that need no history (a credential the user did not give sent out, secrets read
and data sent out), the allow list and ``--review``. A flag on the command line overrides the install. Nothing is run, written
to a log or stored, and nothing is masked. What needs a session's history (a tool output that tried to instruct the agent, an
address that came from one), the threat memory, the LLM judge, the intent classifier and the MCP checks need a live hook, so a
hook can be stricter than this answer.

Exit status: 0 allow, 1 ask, 2 deny, 64 a usage error (an empty command, an unknown option, a directory that is not there).
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from . import winpaths

_EXIT = {"allow": 0, "ask": 1, "deny": 2}
USAGE_ERROR = 64   # EX_USAGE of sysexits.h: 2 is a deny
_NOT_COVERED = ("Not covered: what needs a session's history (a tool output that tried to instruct the agent, an address "
                "that came from one), the threat memory, the LLM judge, the intent classifier and the MCP checks; a hook may be "
                "stricter than this answer.")
_NO_RULE = "no rule matched this command"


@dataclass
class Install:
    """The user's install as far as it changes what a shell command is checked against."""
    harnesses: list[str] = field(default_factory=list)   # those with an IntentShield hook, in the order of install.HARNESSES
    builtin_tools: bool = False
    infra_rules: bool = True
    review: str = "tainted"
    argv: list[str] = field(default_factory=list)        # the command line of the hook that guards the built-in tools
    differs: list[str] = field(default_factory=list)     # harnesses whose --builtin-tools hooks have other options than argv
    plugins: list[str] = field(default_factory=list)     # enabled IntentShield plugins of Claude Code
    twice: bool = False                                  # a plugin and `install claude` are both active

    @property
    def found(self) -> bool:
        return bool(self.harnesses)

    def say(self) -> str:
        if not self.found:
            return ("none found (no IntentShield hook in the usual settings files of claude, codex, copilot, cursor, gemini or "
                    "opencode); the built-in rules are shown. `intentshield install <harness> --builtin-tools` guards the shell "
                    "tool")
        names = ", ".join(self.harnesses)
        if self.plugins:
            twice = ", and `install claude` too: each call is judged twice" if self.twice else ""
            names += f" (claude by the plugin {', '.join(self.plugins)}{twice})"
        if not self.builtin_tools:
            return (f"{names}, without --builtin-tools: the hook does not check shell commands at all, so this is what the rules "
                    f"would say with it (`intentshield install {self.harnesses[0]} --builtin-tools`)")
        said = f"{names}, --builtin-tools, infrastructure rules {'on' if self.infra_rules else 'off'}"
        if self.differs:
            said += f" (the hooks of {', '.join(self.differs)} have other options; these are the first one's)"
        return said

    def as_json(self) -> dict[str, Any]:
        return {"found": self.found, "harnesses": self.harnesses, "builtin_tools": self.builtin_tools,
                "infra_rules": self.infra_rules, "review": self.review}


def _option(argv: list[str], name: str) -> str | None:
    """The value of ``--name V`` or ``--name=V`` on a hook's command line, or None."""
    for n, word in enumerate(argv):
        if word == name:
            return argv[n + 1] if n + 1 < len(argv) else None
        if word.startswith(name + "="):
            return word.partition("=")[2]
    return None


def read_install(home: Path, cwd: Path) -> Install:
    """What the installed hooks of the user's and the project's settings files say, read as ``doctor`` reads them."""
    from . import doctor
    from .install import plugin, settings

    hooks = doctor.installed_hook_argvs(home, cwd)
    found = Install(harnesses=list(dict.fromkeys(harness for harness, _ in hooks)))
    found.plugins = [p.key for p in plugin.enabled_plugins(home, cwd) if p.hooks and p.hooks.is_file()]
    found.twice = bool(found.plugins) and settings.has_settings_hooks("claude", home, cwd)
    guards = [(harness, argv) for harness, argv in hooks if "--builtin-tools" in argv]
    if guards:
        found.builtin_tools, found.argv = True, guards[0][1]
        found.infra_rules = "--no-infra-rules" not in found.argv
        found.review = _option(found.argv, "--review") or "tainted"
        found.differs = list(dict.fromkeys(h for h, argv in guards[1:]
                                           if ("--no-infra-rules" not in argv, _option(argv, "--review")) !=
                                           (found.infra_rules, _option(found.argv, "--review"))))
    return found


def _allow_list(install: Install, home: Path) -> Any:
    """The user's allow list as the hook that guards the built-in tools reads it, or None (the hook's own code decides where it
    is and whether it may be read)."""
    from .harness import allowlist

    if not install.builtin_tools:
        return None
    db = _option(install.argv, "--db") or os.getenv("INTENTSHIELD_HOOK_DB") or str(home / ".intentshield" / "hooks.db")
    return allowlist.for_hook(db, install.argv)


class _NoRows:
    """A session database with no row: a clean session, nothing observed, nothing flagged."""
    def execute(self, *args: Any) -> "_NoRows":
        return self

    def fetchone(self) -> None:
        return None

    def __iter__(self) -> Any:
        return iter(())


def _own_rules(install: Install, home: Path, cwd: str) -> Any:
    """The user's own rules and those of the repository, as the installed hook reads them."""
    from .harness import ownrules

    db = _option(install.argv, "--db") or os.getenv("INTENTSHIELD_HOOK_DB") or str(home / ".intentshield" / "hooks.db")
    return ownrules.for_hook(db, cwd)


def _hook_verdict(allow: Any, own: Any, review: str, infra: bool, text: str, cwd: str) -> tuple[Any, tuple[str, str] | None]:
    """(the verdict the hook gives a shell tool call with ``text`` in a clean session, (the allow list entry, the rules'
    reason) when the list relaxed an ask): the hook's own ``HarnessGuard.shell``, so the session rules that need no history
    (a credential the user did not give sent out, secrets read and data sent out), the text rules, the allow list and
    ``--review`` combine as they do in the hook. The guard has no session state, no threat memory and no judge: nothing is
    opened, stored or sent."""
    from .harness.guard import HarnessGuard

    class Clean(HarnessGuard):
        def __init__(self) -> None:   # not HarnessGuard's: that opens the session database and the threat memory
            self.allow, self.review, self.cwd, self.last_relaxed = allow, review, cwd, None
            self.own = own
            self.homes, self.infra_rules, self.db = (), infra, cast(sqlite3.Connection, _NoRows())

        def _load(self, session: str) -> tuple[str, set[str]]:
            return "", set()

        def _flagged(self, session: str, soft: bool = True) -> bool:
            return False

        def _known_threat(self, intent: str, values: set[str], arguments: Any) -> None:
            return None

        def _judged(self, verdict: Any, intent: str, tool: str, arguments: dict[str, Any]) -> Any:
            return verdict

    guard = Clean()
    return guard.shell("check", "builtin:Bash", text), guard.last_relaxed


def _usage_error(parser: argparse.ArgumentParser, message: str) -> Any:
    """argparse's usage error with exit status 64 (2 means deny); for a command typed with options in it, how to put it after
    --."""
    hint = ""
    if message.startswith("unrecognized arguments"):
        hint = "\nIf these are part of the command, put -- before it: intentshield check -- rm -rf /tmp/x"
    parser.print_usage(sys.stderr)
    print(f"{parser.prog}: error: {message}{hint}", file=sys.stderr)
    raise SystemExit(USAGE_ERROR)


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser(
        "check", help="what the shell rules say about a command (the command is read, never run)",
        description="Asks the shell rules of --builtin-tools what they say about one command: allow, ask or deny, and why. "
                    "The command is never run. It follows your install: the options of your installed hooks "
                    "(--builtin-tools, --no-infra-rules, --db, --review) and your allow list apply as the hook applies them, and "
                    "the output says which install it used. A flag here overrides the install.\n"
                    "Several words are joined with single spaces into one command; put options of the command itself after --"
                    ".\nExample: intentshield check 'terraform destroy'",
        epilog="exit status: 0 allow, 1 ask, 2 deny, 64 a usage error (no command, an empty one, an unknown option, a --cwd that "
               "is not a directory). Give - (or a pipe and no argument) to read the command from stdin; bytes that are not "
               "UTF-8 are read as the replacement character.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.error = lambda message: _usage_error(p, message)  # type: ignore[method-assign]
    p.add_argument("text", nargs="*", metavar="COMMAND", help="the command text (several words are joined with spaces); "
                                                                 "- reads it from stdin")
    p.add_argument("--infra-rules", action=argparse.BooleanOptionalAction, default=None,
                   help="apply (or, with --no-infra-rules, leave out) the rules for cloud, cluster, volume, database and "
                        "publishing commands; default: as your install, and on without one")
    p.add_argument("--cwd", default=None, metavar="DIR",
                   help="the directory the command would run in (default: the current directory); some verdicts depend on it")
    p.add_argument("--json", action="store_true", help="print one JSON object instead of text")


def _command(args: argparse.Namespace) -> str | None:
    """The text to check, or None when no command was given and stdin is a terminal."""
    words = args.text
    if words == ["-"] or (not words and not sys.stdin.isatty()):
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is not None:   # bytes that are not UTF-8 become U+FFFD: the rules still read the rest
            return str(buffer.read().decode("utf-8", errors="replace"))
        return sys.stdin.read()
    return " ".join(words) if words else None


def _notes(hit: Any) -> list[str]:
    """What an ask means for the allow list and for ``--review never`` (see ``Guard._relaxed`` and ``Guard._stricter``)."""
    if hit.limit or hit.grave:
        review = "--review never turns this ask into a deny."
    else:
        review = "--review never drops this ask: the call runs."
    if hit.limit:
        relax = "The allow list cannot relax it: the command could not be read in full."
    elif hit.firm:
        relax = "The allow list cannot relax it: it stands for more than the command's own text."
    elif hit.grave:
        relax = "The allow list cannot relax it: it is a grave ask of the infrastructure rules."
    elif winpaths.WINDOWS:
        relax = "Nothing relaxes it: no allow list is read on Windows."
    else:
        relax = "The allow list can relax it (`intentshield allow --help`)."
    return [relax, review]


def run(args: argparse.Namespace) -> int:
    text = _command(args)
    if text is None:
        print("intentshield check: no command given. Pass it as one argument, or pipe it in: "
              "echo 'rm -rf /' | intentshield check -", file=sys.stderr)
        return USAGE_ERROR
    if not text.strip():
        print("intentshield check: the command is empty. Pass the command text as one argument, in quotes.", file=sys.stderr)
        return USAGE_ERROR
    cwd = os.path.abspath(args.cwd if args.cwd is not None else os.getcwd())
    if not os.path.isdir(cwd):
        print(f"intentshield check: --cwd {args.cwd}: not a directory (the rules read the directory the command would run in).",
              file=sys.stderr)
        return USAGE_ERROR
    from . import dangerous  # the rules are loaded when a command is checked, not for every other subcommand

    home = Path.home()
    install = read_install(home, Path(cwd))
    infra = install.infra_rules if args.infra_rules is None else bool(args.infra_rules)
    raw = dangerous.assess_shell(text, cwd=cwd, infra_rules=infra)
    verdict, spared = _hook_verdict(_allow_list(install, home), _own_rules(install, home, cwd), install.review, infra, text, cwd)
    decision = verdict.decision
    hit = raw if raw is not None and raw.decision == decision and not spared else None   # the text rules decided
    with_infra = ""   # what the infrastructure rules would say to a command that passes without them
    if not infra and raw is None and (more := dangerous.assess_shell(text, cwd=cwd, infra_rules=True)) is not None:
        with_infra = more.reason
        would = f"without --no-infra-rules this {'asks' if more.decision == 'ask' else 'is refused'}: {more.reason}"
    if spared:
        reason = f"allowed by your allow list entry: {spared[0]}. Without it the rules would ask: {spared[1]}"
    elif decision == "allow" and raw is not None:
        reason = f"your install has --review never, so the hook lets this run without asking. The rules would ask: {raw.reason}"
    elif decision == "allow":
        reason = _NO_RULE
    else:
        reason = verdict.reason.removeprefix("IntentShield: ")
    rule = "" if decision == "allow" else verdict.rule or "session"
    if args.json:
        print(json.dumps({"decision": decision, "reason": reason, "grave": bool(hit and hit.grave),
                          "firm": bool(hit and hit.firm), "limit": hit.limit if hit else "",
                          "infra_rules": infra, "cwd": cwd,
                          "allow_list_entry": spared[0] if spared else "", "without_allow_list": spared[1] if spared else "",
                          "with_infra_rules": with_infra, "install": install.as_json(), "rule": rule}))
        return _EXIT[decision]
    print(f"{decision}: {reason}")
    if rule:
        print(f"  Rule: {rule} (a call that {about})" if (about := dangerous.RULE_IDS.get(rule)) else f"  Rule: {rule}")
    if hit and decision == "ask":
        for note in _notes(hit):
            print(f"  {note}")
    if with_infra:
        print(f"  {would}")
    print(f"  Your install: {install.say()}.")
    print(f"  Rules: built-in shell rules, infrastructure rules {'on' if infra else 'off'}"
          f"{' (from your flag)' if args.infra_rules is not None else ' (from your install)' if install.found else ''}; "
          f"directory {cwd}.")
    print(f"  {_NOT_COVERED}")
    return _EXIT[decision]
