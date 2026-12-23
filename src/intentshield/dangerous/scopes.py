"""Where each command of a line stands: in which ``( )``, part of a pipe, list that goes to the background or body of a function.
What such a command changes is gone after it (see ``kept``); what a body changes, it changes where the function is called."""
from __future__ import annotations

import re
from itertools import count

from .core import _Stage

_ENDS = {"{": "}", "if": "fi", "while": "done", "until": "done", "for": "done", "select": "done", "case": "esac"}
_GOES_ON = frozenset({"then", "do", "else", "elif", "!", "time"})
_NAME = re.compile(r"[\w.:-]+")
# Words before a command that run it in this shell. Any other program that runs a ``cd`` (``sudo``, ``env``) moves only itself.
SAME_SHELL = frozenset({"command", "builtin", "time", "noglob", "nocorrect"})


class _Open:
    """A ``( )``, a ``{ }``, an ``if``, a loop or a ``case`` that is open, or the line itself. ``list`` and ``part`` are where the
    list and the part of a pipe that are being read begin."""

    def __init__(self, at: int, end: str = "", shell: bool = False, function: str = "") -> None:
        self.at = self.list = self.part = at
        self.end, self.shell, self.function = end, shell, function   # the function whose body it is
        self.named = ""   # the word before a ``(``: a function when a ``)`` follows at once
        self.command = False   # that word is in the list of commands, as the ``go`` of ``function go()`` is not
        self.parts: list[tuple[int, int]] = []


class Scopes:
    """The subshells of one list of commands as its words and operators arrive. ``inside`` of a command gets a number for each
    subshell that it runs in, the innermost first: a subshell gets its number when it ends."""

    def __init__(self, numbers: count[int] | None = None) -> None:
        self.numbers = numbers or count(1)
        self.open = [_Open(0)]
        self.bodies: dict[str, list[tuple[int, list[_Stage]]]] = {}   # of each function: where a body ends, and its commands
        self.defines: set[int] = set()   # the commands that are the ``go`` of a ``go()``
        self.named = self.defined = ""   # the word that is a command of its own, and the one before a ``()``
        self.before = ";"   # the operator before the command that is read
        self.chain, self.chains = 1, count(2)   # a number for each run of commands that ``&&`` joins, 0 after a ``||``

    def _wrap(self, stages: list[_Stage], start: int) -> None:
        number = next(self.numbers)
        for stage in stages[start:]:
            stage.inside.append(number)

    def _pipe_ends(self, stages: list[_Stage]) -> None:
        top = self.open[-1]
        for start, end in [*top.parts, (top.part, len(stages))] if top.parts else []:
            number = next(self.numbers)
            for stage in stages[start:end]:
                stage.inside.append(number)
        top.parts, top.part = [], len(stages)

    def _close(self, stages: list[_Stage]) -> None:
        self._pipe_ends(stages)
        done = self.open.pop()
        if done.shell:
            self._wrap(stages, done.at)
        if done.function:
            self._wrap(stages, done.at)
            own = [stage for stage in stages[done.at:] if len(stage.inside) == 1]   # not what stands in a ``( )`` in it
            self.bodies.setdefault(done.function, []).append((len(stages), own))

    def command(self, words: list[str], stages: list[_Stage]) -> None:
        """``words``, with the reserved words before the command, are read; the command itself is not in ``stages`` yet."""
        i, at, apart, defined, rest = 0, len(stages), False, self.defined, list[str]()
        self.defined = ""
        while i < len(words):
            word = words[i]
            i += 1
            if word in _ENDS:
                self.open.append(_Open(at, _ENDS[word], apart, defined))
                apart, defined = False, ""
                if word in ("for", "select", "case"):
                    break
            elif len(self.open) > 1 and word == self.open[-1].end and word != ")":
                self._close(stages)
            elif word == "function" and i < len(words):
                defined, i = words[i], i + 1
            elif word == "coproc":
                apart, i = True, i + (words[i + 1:i + 2] == ["{"])
            elif word not in _GOES_ON:
                rest = words[i - 1:]
                break
        self.defined = "" if rest else defined   # ``function go`` or ``go()``, and the body on a later line
        self.named = defined or (rest[0] if len(rest) == 1 and _NAME.fullmatch(rest[0]) else "")

    def place(self, stage: _Stage, words: list[str]) -> None:
        """Notes on ``stage``, which ``words`` are, whether it runs in any case, and with which commands it is joined."""
        stage.sure = len(self.open) == 1 and self.before in (";", "&")
        stage.chain = self.chain
        if words[:1] == ["coproc"] and len(self.open) == 1:
            stage.inside.append(next(self.numbers))

    def operator(self, token: str, stages: list[_Stage], empty: bool) -> None:
        """An operator arrived. ``empty``: no command stands before it."""
        if token == "(":
            self.open.append(_Open(len(stages), ")", True, self.defined if empty else ""))
            self.open[-1].named, self.open[-1].command = "" if empty else self.named, not self.defined
            self.defined = ""
            return
        if token == ")":
            if next((level.end for level in reversed(self.open) if level.end in (")", "esac")), "") == ")":
                while self.open[-1].end != ")":
                    self._close(stages)
                here = self.open[-1]
                self.defined = here.named if empty and here.at == len(stages) else ""   # ``go()``
                if self.defined and here.command:
                    self.defines.add(len(stages) - 1)
                self._close(stages)
                self.before = ")"
                return
            token = ";"   # the end of a pattern of a ``case``
        if token == ";" and empty and self.before in ("&&", "||", "|", "|&"):
            return   # a line that ends in one goes on in the next
        if token == ";" and self.defined:
            return   # and so does one that ends in ``go()``: its body follows
        self.before, top = token, self.open[-1]
        if token in ("|", "|&"):
            top.parts.append((top.part, len(stages)))
            top.part = len(stages)
            return
        self._pipe_ends(stages)
        self.chain = self.chain if token == "&&" else 0 if token == "||" else next(self.chains)
        if token == "&":
            self._wrap(stages, top.list)
        if token not in ("&&", "||"):
            top.list = len(stages)

    def finish(self, stages: list[_Stage], apart: bool = False) -> None:
        """The end of the text, or of a ``<( )``, which is ``apart``."""
        while len(self.open) > 1:
            self._close(stages)
        self._pipe_ends(stages)
        for k, stage in enumerate(stages) if self.bodies else ():
            name = next((word for word in stage.argv if word not in SAME_SHELL), "")
            for end, own in reversed(self.bodies.get(name, [])) if k not in self.defines else ():
                where = own[0].inside[1:] if own else []   # one that is defined in a ``( )`` is known in it alone
                if end <= k and (not where or stage.inside[-len(where):] == where):
                    stage.body = own
                    break
        if apart:
            self._wrap(stages, 0)
