"""The temporary directory that a line makes itself and deletes again: ``tmp=$(mktemp -d); ...; rm -rf "$tmp"``. The variable
holds a directory that ``mktemp`` has just made, or nothing when it failed, and ``rm -rf ""`` deletes nothing."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import replace

from .core import _bin, _Stage
from .runners import _unwrap

_MAKES = r"mktemp[ \t]+-d(?:[ \t]+(?:-t[ \t]+)?[\w./-]+)?"
_MADE = re.compile(r"([A-Za-z_]\w*)=(?:\$\([ \t]*" + _MAKES + r"[ \t]*\)|`" + _MAKES + "`)")
_CALLS_MKTEMP = re.compile(r"(?:\$\([ \t]*|`)" + _MAKES + r"[ \t]*[)`]")
# What may give a variable another value, or make ``mktemp`` another program, with no word here that says so. Read without
# quotes and backslashes: ``\\. ./env.sh`` sources the file too.
_MAY_CHANGE = re.compile(r"(?:^|[\s;&|(){}])(?:eval|source)\s|\b(?:IFS|PATH)\+?=|\$\{!|\(\([^)]{0,200}\$[\w{]"
                         r"|\bprintf\s+-v\S|\bwait\s+-\w*p\w"   # the name stands against the option
                         # a dot is that command where one begins, and a folder in ``cp -r . "$tmp"``
                         r"|(?:^|[\n;&|(){}]|\b(?:do|then|else|elif|if|while|until|time|builtin|command)[ \t]|![ \t]"
                         r"|=[^\s;&|=]*[ \t])"
                         r"[ \t]*\.[ \t]+[^\s;&|)]")
_REDIRECT = re.compile(r"[<>]+&?[ \t]*[^\s<>]*")
_SETS = re.compile(r"\b(?:(?:read|mapfile|readarray|getopts|let|unset|export|readonly|declare|typeset|local)\b"
                   r"|printf\s+-v|wait\s+-\w*p)")
# after such a word: a name that the shell fills in (``read "$n"``, ``read t{mp,}``, not ``export X="$n"``), one written against
# its option, or ``-n``, which makes the name stand for another variable
_ANY_NAME = re.compile(r"[\s,][^\s=]*[$`{*?\[]|\s-\w*(?:[apv]\w|n)")
# known only when it runs (``"$tmp/run"`` is a program), written with a list or a pattern (``r{ead,}``), or a dot
_UNKNOWN = re.compile(r"\$\w+$|\$\{[^}]*\}$|\$\(|`|\.$|[\w.-]*(?:\{[^}]*,|[*?])")
_QUOTES = re.compile(r"[\\'\"]")
_PLACE = "/tmp/tmp.made-by-this-line"   # what the rules read for it


def _sets_any(text: str) -> bool:
    """Something in ``text`` may set a variable whose name does not stand there."""
    bare = _QUOTES.sub("", text)
    if _MAY_CHANGE.search(bare):
        return True
    parts = [_REDIRECT.sub("", part) for part in re.split(r"[\n;&|]", bare)]
    return any((found := _SETS.search(part)) and _ANY_NAME.search(part, found.end()) for part in parts)


def _only(text: str, name: str, named: int) -> bool:
    """``text`` names the variable ``name`` ``named`` times without a ``$`` (each may set it), also when its quotes are taken away
    (``read t"mp"``), gives it no value in a ``${ }``, and never writes ``$name`` as a word without quotes, which the shell may
    split."""
    names = re.compile(rf"(?<![\w$./{{-]){name}(?![\w./-])|(?<!\$)\{{{name}\b")
    return (len(names.findall(text)) == len(names.findall(_QUOTES.sub("", text))) == named
            and not re.search(rf"\$\{{{name}:?=", text)
            and not re.search(rf"(?:^|[\s=])\$(?:{name}\b|\{{{name}\}})(?=[\s;&|()]|$)", text))


class Temporary:
    """The variables that hold such a directory, as the commands of ``text`` are read in turn. ``given``: those of the line that
    ``text`` stands in, in a ``trap``."""

    def __init__(self, text: str, given: Iterable[str]) -> None:
        self.text = text
        # no function or alias of that name
        self.plain = "mktemp" in text or bool(given)
        self.plain = self.plain and text.count("mktemp") == len(_CALLS_MKTEMP.findall(text)) and not _sets_any(text)
        self.made: dict[str, _Stage | None] = {name: None for name in given if self.plain and _only(text, name, 0)}

    def after(self, stage: _Stage) -> None:
        if self.plain and _UNKNOWN.match((_unwrap(stage)[0].argv or [""])[0]):   # ``$r "$n"`` may be a ``read``
            self.plain, self.made = False, {}
        found = _MADE.fullmatch(stage.argv[0]) if self.plain and len(stage.argv) == 1 and not stage.redirects else None
        if found and _only(self.text, found[1], 1) and (stage.sure or stage.chain):
            self.made[found[1]] = stage

    def names(self, stage: _Stage) -> frozenset[str]:
        """The variables that are sure to be set when ``stage`` runs: before it, whatever else happened, or by a command that it
        is joined to with ``&&``. One that is set in a ``( )`` is not set after it."""
        return frozenset(name for name, by in self.made.items() if by is None or (by.sure or by.chain == stage.chain)
                         and (not by.inside or stage.inside[-len(by.inside):] == by.inside))

    def written_out(self, stage: _Stage) -> _Stage:
        """``rm -rf "$tmp"`` with the directory for the variable, and any other command as it is."""
        words = _unwrap(stage)[0].argv if self.made else []
        if not words or _bin(words[0]) != "rm":
            return stage
        own = {word for name in self.names(stage) for word in (f"${name}", f"${{{name}}}")}
        return replace(stage, argv=[_PLACE if word in own else word for word in stage.argv]) if own else stage
