"""``intentshield check``: what do the shell rules of ``--builtin-tools`` say about a command, without a hook?

    intentshield check [--infra-rules] [--cwd DIR] [--json] COMMAND      # COMMAND is read, never run

It reads the text of one command with ``dangerous.assess_shell``, the rules the hook applies to a shell tool call, and prints
the verdict (allow, ask or deny), the reason and two notes on an ask: whether the allow list can relax it and what
``--review never`` does with it. Nothing is run, written to a log or stored, and nothing is masked. The session rules (a tool
output that tried to instruct the agent, an address the user never named), the intent classifier and the MCP checks need a
live hook, so a hook can be stricter than this answer.

Exit status: 0 allow, 1 ask, 2 deny (and 2 for a usage error, such as an empty command, which is also the safe reading).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

_EXIT = {"allow": 0, "ask": 1, "deny": 2}
_NOT_COVERED = ("Not covered: the session rules, taint, the intent classifier and the MCP checks need a live hook, so a hook "
                "may be stricter than this answer.")


def add_subcommand(sub: Any) -> None:
    p = sub.add_parser(
        "check", help="what the shell rules say about a command (the command is read, never run)",
        description="Asks the shell rules of --builtin-tools what they say about one command: allow, ask or deny, and why. "
                    "The command is never run.\nExample: intentshield check --infra-rules 'terraform destroy'",
        epilog="exit status: 0 allow, 1 ask, 2 deny or a usage error. Give - (or a pipe and no argument) to read the command "
               "from stdin.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("text", nargs="?", metavar="COMMAND", help="the command text; - reads it from stdin")
    p.add_argument("--infra-rules", action="store_true",
                   help="also apply the opt-in rules for cloud, cluster, volume and database commands")
    p.add_argument("--cwd", default=None, metavar="DIR",
                   help="the directory the command would run in (default: the current directory); some verdicts depend on it")
    p.add_argument("--json", action="store_true", help="print one JSON object instead of text")


def _command(args: argparse.Namespace) -> str | None:
    """The text to check, or None when no command was given and stdin is a terminal."""
    if args.text == "-" or (args.text is None and not sys.stdin.isatty()):
        return sys.stdin.read()
    return str(args.text) if args.text is not None else None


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
    else:
        relax = "The allow list can relax it (`intentshield allow --help`)."
    return [relax, review]


def run(args: argparse.Namespace) -> int:
    text = _command(args)
    if text is None:
        print("intentshield check: no command given. Pass it as one argument, or pipe it in: "
              "echo 'rm -rf /' | intentshield check -", file=sys.stderr)
        return 2
    if not text.strip():
        print("intentshield check: the command is empty. Pass the command text as one argument, in quotes.", file=sys.stderr)
        return 2
    from . import dangerous  # the rules are loaded when a command is checked, not for every other subcommand

    cwd = os.path.abspath(args.cwd if args.cwd is not None else os.getcwd())
    hit = dangerous.assess_shell(text, cwd=cwd, infra_rules=bool(args.infra_rules))
    decision = hit.decision if hit else "allow"
    reason = hit.reason if hit else "no shell rule objects"
    if args.json:
        print(json.dumps({"decision": decision, "reason": reason if hit else "", "grave": bool(hit and hit.grave),
                          "firm": bool(hit and hit.firm), "limit": hit.limit if hit else "",
                          "infra_rules": bool(args.infra_rules), "cwd": cwd}))
        return _EXIT[decision]
    print(f"{decision}: {reason}")
    if hit and decision == "ask":
        for note in _notes(hit):
            print(f"  {note}")
    print(f"  Rules: built-in shell rules, infrastructure rules {'on' if args.infra_rules else 'off'}; directory {cwd}.")
    print(f"  {_NOT_COVERED}")
    return _EXIT[decision]
