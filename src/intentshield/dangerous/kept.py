"""What the shell keeps of a command for the commands after it. A ``cd`` or a ``D=x`` in a ``( )``, in a part of a pipe or in a
list that goes to the background changes nothing after it, and in a function only where that is called (``scopes`` notes where
each stands); neither does ``sudo cd x``. The rules read a command both ways, and the stricter verdict counts."""
from __future__ import annotations

import re
from typing import Any

from .core import _bin, _Stage
from .parsing import _ASSIGN
from .runners import _unwrap
from .scopes import SAME_SHELL
from .variables import _DECLARERS, _track, _track_copies

_SETS = _DECLARERS | {"cd", "pushd", "popd", "read", "mapfile", "unset", "for", "eval"}
_MOST_STEPS = 5_000   # commands of functions that are followed where these are called; after that the directory is not known
_READ = re.compile(r"\$\{?([A-Za-z_]\w*)")
_COMMENT, _ENDS, _MOVES = re.compile(r"(?:^|[\s;&|(<>])#"), re.compile(r"[;&|()]"), re.compile(r"\b(?:cd|pushd|popd)\b|\w=")
_LOCAL = frozenset({"local", "typeset", "declare"})   # in a function: the variable is as it was when that ends


def moves_in_comment(text: str) -> bool:
    """A comment in ``text`` holds a sign that ends a command and then a ``cd`` or an assignment, which the first reading takes
    for one. Only the first ``#`` of a line is looked at: what follows a later one follows this one too."""
    for line in text.split("\n") if "#" in text else ():
        if (start := _COMMENT.search(line)) and (end := _ENDS.search(line, start.end())) and _MOVES.search(line, end.end()):
            return True
    return False


def _of_this_shell(stage: _Stage) -> bool:
    """The command is run by the shell itself and not by a program before it, as in ``sudo cd /``."""
    words = stage.argv
    while words and (words[0] in SAME_SHELL or _ASSIGN.match(words[0])):
        words = words[1:]
    while words[:1] and words[0] in ("-p", "--"):
        words = words[1:]
    bare = _unwrap(stage)[0].argv
    return not bare or words[:1] == bare[:1] and "/" not in words[0]


def _changes(stage: _Stage) -> bool:
    bare = _unwrap(stage)[0]
    return _bin(bare.argv[0]) in _SETS if bare.argv else bool(bare.assigns)


def _made_local(stage: _Stage) -> list[str]:
    """The variables that ``local D=x`` in the body of a function gives a value until the function ends."""
    words = _unwrap(stage)[0].argv
    if not words or words[0] not in _LOCAL or any(word[:1] == "-" and "g" in word for word in words):
        return []
    return [word.partition("=")[0].rstrip("+") for word in words[1:] if word[:1] != "-"]


class Kept:
    """The directory and the variables that the shell has at each command."""

    def __init__(self, cwd: str | None) -> None:
        self.env, self.copies = dict[str, list[str]](), dict[str, list[str]]()
        self.where: dict[str, Any] = {"cwd": cwd, "stack": []}
        self.outer: list[tuple[int, dict[str, list[str]], dict[str, list[str]], dict[str, Any]]] = []
        self.steps = _MOST_STEPS

    @staticmethod
    def needed(stages: list[_Stage]) -> bool:
        """Some command changes the directory or a variable, and the shell does not keep it."""
        return any((stage.inside or not _of_this_shell(stage)) and _changes(stage) for stage in stages)

    def enter(self, stage: _Stage) -> None:
        """Goes to where ``stage`` runs: what the subshells that ended before it changed is as it was."""
        path, same = stage.inside[::-1], 0
        while same < min(len(path), len(self.outer)) and self.outer[same][0] == path[same]:
            same += 1
        if same < len(self.outer):
            _, self.env, self.copies, self.where = self.outer[same]
            del self.outer[same:]
        for number in path[same:]:
            self.outer.append((number, self.env, self.copies, self.where))
            self.env, self.copies = dict(self.env), dict(self.copies)
            self.where = {"cwd": self.where["cwd"], "stack": list(self.where["stack"])}

    def differs(self, stage: _Stage, env: dict[str, list[str]], cwd: str | None) -> bool:
        """``stage`` means something else here than with ``env`` in ``cwd``: another directory, or another value that is known."""
        if self.where["cwd"] != cwd:
            return True
        words = [*stage.argv, *(target for _, target in stage.redirects)]
        return any(name in self.env and self.env[name] != env.get(name) for word in words for name in _READ.findall(word))

    def after(self, stage: _Stage, cut: frozenset[str], fed: list[str] | None, levels: int = 5) -> None:
        self.steps -= 1
        if stage.body and levels and self.steps > 0:
            before = dict[str, tuple[list[str] | None, list[str] | None]]()
            for step in stage.body:
                for name in _made_local(step):
                    before.setdefault(name, (self.env.get(name), self.copies.get(name)))
                self.after(step, cut, None, levels - 1)
            for name, values in before.items():
                for held, value in zip((self.env, self.copies), values):
                    held.pop(name, None)
                    held |= {name: value} if value is not None else {}
        elif stage.body:
            self.where["cwd"] = None
        elif _of_this_shell(stage):
            _track_copies(stage, self.env, self.copies, cut)
            _track(stage, self.env, self.where, fed)
