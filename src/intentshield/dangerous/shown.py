"""Text that stands in the command line and that a shell on the same line may run.

``echo 'rm -rf ~' | sh`` is read where the pipe is read: the shell runs what the ``echo`` prints, and nothing else. Between the
two there may be more than can be followed one program at a time: a filter (``| sort | sh``), a loop, a function, an ``if``, a
variable, a substitution (``eval "$(echo ...)"``), a ``read``. This module reads such a line a second time, and coarsely. Where
something runs a text that is only known when the line runs (:func:`runs_computed_text`), each text that the line prints, stores
or passes on is judged as a command when it can come to what runs it (:class:`Line`). The stricter of the two readings counts, so
this one can only add an ask or a refusal.

"Can come to it" is decided for a place and not for a text. What a command prints counts when a pipe leads from it to something
that runs or stores its input, when it stands in a substitution or in a function called in such a place, and when it goes to a
file that the line runs or reads (told by the last part of its name, so ``./s`` and ``dir/s`` are ``s``). What only goes to the
screen does not. The value of a variable counts when the variable is named by what runs a text, or by something that counts. In
doubt a text counts.

A text that is changed on the way (``tr x r``, ``${X/x/r}``), put together from single letters, or read from a file that the line
does not write is not found here."""
from __future__ import annotations

import fnmatch
import re
import shlex
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from intentshield.shell import decoding
from intentshield.shell.heredocs import find_heredocs

from .core import _MAX_STAGES, _bin, _most, _Stage
from .parsing import (
    _INTERPRETERS,
    _SHELLS,
    _mask_data,
    _shell_options_end,
    _stages,
    _substitutions,
    reads_stdin_program,
    shell_code_indexes,
)
from .runners import _unwrap
from .writes import _FIND_RUNS

MAX_CODE = 4   # commands that take their name or an argument from a text (``xargs sh -c``) and are read with each text
MAX_SHOWN = 500   # texts of one line that are judged; a line with more is asked about
MAX_SHOWN_TEXT = 100_000   # characters in all of them; the same
MAX_VALUES = 16   # values of one variable that are tried in a file's name; with more it may be any file
MAX_ROUNDS = 12   # times the units are gone through to see what comes where; then everything counts
# A line with none of these runs no computed text, and is not read again.
_MAY_RUN = re.compile(r"sh\b|\beval\b|\bsource\b|(?:^|[\s;&|({])\.[ \t]|"
                      r"(?:^|[;&|({\n]|\b(?:do|then|else|exec|command|sudo|env)[ \t])[ \t]{0,20}(?:\"?[$`]|\"\")")
# A program that is named by its path, where a command starts: ``./s``, which may be a file that the line writes.
_RUNS_A_PATH = re.compile(r"(?:^|[;&|({\n]|\b(?:do|then|else|exec|command|sudo|env)[ \t])[ \t]{0,20}[\w.~$-]{0,80}/")
_COMPUTED = re.compile(r"[$`]|\"\"|\{\}|%")
_ARGUMENT = re.compile(r"\$\{?[!#]?[@*1-9]|\"\"")   # an argument of the shell or function; ``"$@"`` may be an empty word
# The first word of a command that is an argument of the shell or function that runs it: ``"$@"``, ``$1``.
_RUNS_ARGUMENT = re.compile(
    r"(?:^|[;&|({\n]|\b(?:do|then|else|exec|eval|sudo|command|env)\b)[ \t]{0,20}(?:\"\"|\"?\$\{?[@*\d])")
_FUNCTION = re.compile(r"(?:^|(?<=[\s;&|(){}]))(?:function[ \t]{1,8}([\w.:-]{1,80})(?:[ \t]{0,8}\(\))?|"
                       r"([\w.:-]{1,80})[ \t]{0,8}\(\))\s{0,80}([{(])")
_BRACKET = re.compile(r"[{}()]")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_ASSIGNED = re.compile(r"([A-Za-z_]\w*)(?:\[\w*\])?\+?=(.+)", re.S)
_INTO = re.compile(r"(?<![\w$])([A-Za-z_]\w*)[+:]?=\"?$")   # X="$(...)", ${X:=$(...)}: the text before the substitution
_DEFAULTED = re.compile(r"(?<![\w$])([A-Za-z_]\w*)=\"?\$\{\w+:?[-=+]([^{}\n]* [^{}\n]*)\}")   # X=${NAME:-TEXT}
_SETS = re.compile(r"\$\{([A-Za-z_]\w*):?=([^{}]*)\}")   # ${NAME:=TEXT}
_PLACEHOLDER = re.compile(r"(?:-[IJ]|--replace=)(.*)", re.S)
_DEFAULT = re.compile(r"\$\{[A-Za-z_@*\d]\w*:?[-=+]([^${}]* [^${}]*)\}")   # ${NAME:-TEXT}
_ARRAY = re.compile(r"([A-Za-z_]\w*)\+?=")
_VARIABLE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
_AWKS = frozenset({"awk", "gawk", "mawk", "nawk"})
_TAKES_CODE = re.compile(r"-[A-Za-z]{0,6}[ceEr]|--(?:eval|print|run)")
_STRING = re.compile(r"""\"([^\"\n]* [^\"\n]*)\"|'([^'\n]* [^'\n]*)'""")
_PRINTS_FILES = frozenset({"cat", "head", "tail", "sort", "uniq", "grep", "sed", "awk", "tac", "tr", "nl", "cut"})
_DECLARES = frozenset({"export", "declare", "typeset", "local", "readonly"})
_LOOPS = frozenset({"for", "select"})
_LISTS_NAMES = frozenset({"ls", "echo", "printf", "git", "fd", "fdfind"})   # programs that print names of files they are given
_ONLY_CHECKS = re.compile(r"-[a-z]*n[a-z]*|--dry-run|--noexec")   # ``bash -n``: a shell that reads a script and runs nothing
# What of its arguments a function (or the line, with ``set --``) runs.
WHOLE = "whole"    # ``"$@"``: they are one command
JOINED = "joined"   # ``eval "$*"``: they are the text of one
EACH = "each"      # ``eval "$1"``: one of them is the text of one
_COPIES = frozenset({"cp", "mv", "ln", "install", "rsync"})
_STORES_INPUT = frozenset({"read", "mapfile", "readarray"})
_BLOCK_ENDS = frozenset({"done", "fi", "esac", "}", ")"})
# Programs that do not run a here-document they are given. What they print of it goes where their output goes.
_ONLY_READ = frozenset({"cat", "tee", "git", "gh", "glab", "grep", "sed", "sort", "head", "tail", "wc", "tr", "jq", "base64",
                        "less", "more", "mail", "psql", "mysql", "sqlite3", "curl", "patch", "openssl", "gpg"})
_INTO_FILE = re.compile(r">[>|]?[ \t]{0,8}(?![&>|(]|/dev/)([^\s&;|<>()]+)|\btee[ \t]+(?:-a[ \t]+)?([^\s&;|<>()]+)")
_PIPE_AFTER_PARENTHESIS = re.compile(r"\)[^|;&\n()]{0,80}\|(?!\|)")
_PIPE_AT_LINE_END = re.compile(r"\|(&?)[ \t]*(?:#[^\n]*)?\n[ \t\n]*")   # the reader ends a command at the end of a line
_PIPE_INTO_GROUP = re.compile(r"(?<!\|)\|&?(?!\|)(?=[ \t\n]*(?:\(|\{[ \t\n]|(?:if|for|while|until|case|select)\b))")
_GROUP = "::group"   # stands in a pipe for the group, loop or ``if`` that comes after it
_PLACES_APART = re.compile(r">\(|\bcoproc\b")   # output that goes on in another place than the pipe after the command
_MESSAGE = {"git": frozenset({"commit", "tag", "notes", "merge", "stash"}), "gh": frozenset({"pr", "issue", "release"}),
            "glab": frozenset({"mr", "issue", "release"})}
# the first word of a message and of no command: ``Adding``, ``note:``, ``::error::The``, ``==>``, a tick or a cross
_PROSE = re.compile(r"(?:[A-Z][a-z]+\b|[^\s$`'\"/]*:|[^\w\s./~$`'\"\\({!\[-])")
_SEVERAL = re.compile(r"[;&|\n]")
_BRACED = re.compile(r"\$\{(\w+)\}")
_GLOB = re.compile(r"[*?\[]")
_IN_CODE = re.compile(r"\\.|'[^']*'|\"|\$\(|\$\{|`|[()]|(?:^|(?<=[\s;&|()]))#[^\n]*", re.S)
_IN_QUOTES = re.compile(r"\\.|\"|\$\(|\$\{|`", re.S)
_IN_BRACES = re.compile(r"\\.|'[^']*'|\"|\$\(|\$\{|`|\}", re.S)


def may_run_text(text: str) -> bool:
    return bool(_MAY_RUN.search(text)) or (">" in text or "tee" in text) and bool(_RUNS_A_PATH.search(text))


def runs_computed_text(stage: _Stage) -> bool:
    """Something here runs a text that the line makes: a shell that reads its input, ``eval "$x"``, ``sh -c "$(...)"``, a shell
    that ``xargs`` starts, or a command whose first word is an expansion."""
    bare, _ = _unwrap(stage)
    if not bare.argv:
        return False
    first, name = bare.argv[0], _bin(bare.argv[0])
    if not first or first.startswith(("$", "`")):
        return True
    if reads_stdin_program(bare.argv):
        return not any(op == "<" for op, _ in bare.redirects)
    if name == "eval":   # an empty word is what is left of "$@"
        return any(not a or _COMPUTED.search(a) for a in bare.argv[1:])
    code = [bare.argv[k] for k in shell_code_indexes(bare.argv)]
    return name in _SHELLS and (bare.xargs or any(not c or _COMPUTED.search(c) for c in code))


@dataclass(eq=False)
class _Step:
    """One simple command of a unit."""
    stage: _Stage
    bare: _Stage
    name: str             # of its program, without the path
    runs: bool            # a text that is only known as the line runs
    names: frozenset[str]   # every identifier in its words: the variables it may use
    argument: bool        # its words hold ``$1`` or ``"$@"``
    given: tuple[str, ...] = ("*",)   # the files that ``xargs`` or ``find`` gives it, by name or pattern
    counts: bool = False   # it runs a text, or what it prints comes to something that does
    flows: bool = False    # what it prints comes to something that runs or stores it

    @classmethod
    def of(cls, stage: _Stage) -> _Step:
        bare, _ = _unwrap(stage)
        words = [*stage.argv, *(target for _, target in stage.redirects)]
        return cls(stage, bare, _bin(bare.argv[0]) if bare.argv else "", runs_computed_text(stage),
                   frozenset(name for word in words for name in _IDENTIFIER.findall(word)),
                   any(not word or _ARGUMENT.search(word) for word in words))

    def assigned(self) -> Iterator[tuple[str, str]]:
        """(name, value) of each assignment of the command."""
        args = self.bare.argv[1:]
        declared = args if self.name in _DECLARES else []
        for word in (*self.stage.assigns, *self.bare.assigns, *self.stage.argv[:1], *declared):
            if m := _ASSIGNED.fullmatch(word):
                yield m[1], m[2]
        for word in self.stage.argv:   # : ${X:=TEXT}
            if "${" in word:
                yield from ((m[1], m[2]) for m in _SETS.finditer(word))
        if self.name == "printf" and args[:1] == ["-v"] and len(args) > 3:   # printf -v NAME FORMAT TEXT
            yield args[1], " ".join(args[3:])

    def files_run(self) -> list[str]:
        """The files whose text a shell here runs: its script, its input, or every word after ``-c``, whose code may name one."""
        args = self.bare.argv[1:]
        if self.name in (".", "source"):
            return args[:1]
        if self.name not in _SHELLS:
            if self.name == "find" and any(a in _FIND_RUNS and (_bin(b) in _SHELLS and not _ONLY_CHECKS.fullmatch(c) or b == "{}")
                                           for a, b, c in zip(args, args[1:], [*args[2:], ""])):
                return self.lists()
            return self.bare.argv[:1] if self.bare.argv and "/" in self.bare.argv[0] else []
        given = [target for op, target in self.bare.redirects if op == "<"]
        if shell_code_indexes(self.bare.argv):
            return given + args
        options = _shell_options_end(args)
        if any(_ONLY_CHECKS.fullmatch(a) for a in args[:options]):
            return []
        script = args[options:][:1]
        listed = self.bare.xargs and (not script or any(mark in script[0] for mark in _marks(self.stage.argv)))
        return given + (list(self.given) if listed else script)

    def lists(self) -> list[str]:
        """The names or patterns of the files that the command prints or finds; ``*`` when that is not told by its words."""
        args = self.bare.argv[1:]
        if self.name == "find":
            named = [b for a, b in zip(args, args[1:]) if a in ("-name", "-iname", "-path", "-wholename")]
            return named if named and not {"!", "-not", "-o", "-or"} & set(args) else ["*"]
        words = [a for a in args if not a.startswith("-")]
        if self.name not in _LISTS_NAMES or not words or self.name == "git" and words.pop(0) != "ls-files":
            return ["*"]
        return [word if _names_files(word) else "*" for word in words] or ["*"]

    def written(self) -> list[str]:
        """The files its output goes to. The reader does not keep the number before ``>``, so ``2>x`` is one of them."""
        args = self.bare.argv[1:]
        named = (args if self.name == "tee" else [a[3:] for a in args if a.startswith("of=")] if self.name == "dd"
                 else args[1:][-1:] if self.name in _COPIES
                 else [b for a, b in zip(args, args[1:]) if a in ("-o", "--output")])
        return [target for op, target in self.bare.redirects if ">" in op] + named

    def code(self) -> list[str]:
        """The commands that a shell here is given as text: after ``-c``, by ``eval`` and by ``trap``."""
        args = self.bare.argv[1:]
        if self.name == "eval":
            return [" ".join(args)] if args else []
        if self.name == "trap":
            return args[:1] if len(args) > 1 else []
        return [self.bare.argv[k] for k in shell_code_indexes(self.bare.argv)] if self.name in _SHELLS else []


@dataclass(eq=False)
class Unit:
    """The line without the bodies of its functions, one such body, or the inside of a substitution."""
    text: str
    steps: list[_Step]
    captured: bool = False   # what it prints is taken up
    into: str = ""           # by this variable alone: X=$(...)
    ways: set[str] = field(default_factory=set)   # how it runs its arguments, or prints them where something does
    within: Unit | None = None   # the function that a substitution stands in: ``"$@"`` in it means that one's arguments
    loose: bool = False      # what comes where cannot be told for one command: a group before a pipe to a shell
    first: bool = False      # the line itself

    def give(self, args: list[str]) -> Iterator[str]:
        """The texts that are run when the unit is given ``args``."""
        if WHOLE in self.ways:
            yield shlex.join(args)
        if JOINED in self.ways:
            yield " ".join(args)
        if EACH in self.ways:
            yield from (a for a in args if " " in a)

    @property
    def stages(self) -> list[_Stage]:
        return [step.stage for step in self.steps]


class Line:
    """A line that may run a text it makes: its units, and what comes where in them. ``spans``: its substitutions; ``data``: the
    line without quoted data, in which places are looked for; ``levels``: how deep substitutions and functions are gone into."""

    def __init__(self, text: str, data: str, spans: list[tuple[int, int]], levels: int) -> None:
        self.units: list[Unit] = []
        self.functions: dict[str, list[Unit]] = {}
        self.live: set[str] = set()    # variables whose value comes to something that runs it
        self.files: set[str] = set()   # files that are run, or read where it counts: the last parts of their names
        self.cut = False               # a text was too long to fill in all of its variables
        self.unsure = False            # where a function ends cannot be told
        self.values: dict[str, list[str]] = {}   # what the line gives each variable
        self._names: dict[str, frozenset[str]] = {}
        self._add(text, data, spans, levels, Unit("", [], first=True))
        steps = [step for unit in self.units for step in unit.steps]
        for step in steps:
            for name, value in step.assigned():
                self.values.setdefault(name, []).append(value)
            if step.name in _LOOPS and step.bare.argv[2:3] == ["in"]:
                self.values.setdefault(step.bare.argv[1], []).extend(step.bare.argv[3:])
            if step.name == "read":
                for name in step.bare.argv[1:]:
                    self.values.setdefault(name, []).extend(step.given)
        self.runs = [step.stage for step in steps if step.runs]
        written = {name for step in steps for target in step.written() for name in self._named(target)}
        run = {name for step in steps for word in step.files_run() for name in self._named(word)} if written else set[str]()
        self.runs_a_file = _meet(written, run)
        if self.runs or self.runs_a_file:
            self._follow()

    def _add(self, text: str, data: str, spans: list[tuple[int, int]], levels: int, unit: Unit) -> None:
        data = data if len(data) == len(text) else text
        bodies, sure = _function_bodies(data) if levels else ([], True)
        self.unsure |= not sure
        inside = [(a, b) for _, a, b in bodies]
        own = _blank(text, inside)
        found = [d for d in find_heredocs(own) if d.terminated and _head(own, d.line_start, d.body_start)[0] in _ONLY_READ] if (
            "<<" in own) else []
        unit.text = own
        read = _blank(own, [(d.body_start, d.body_end) for d in found])
        if "|" in read:
            groups = [m.end() for m in _PIPE_INTO_GROUP.finditer(_code_alone(_blank(data, inside)))]
            read = _PIPE_AT_LINE_END.sub(r"|\1 ", _with_groups(read, groups))
        unit.steps = [_Step.of(st) for st in _stages(read, []) or []]
        first, into_loops = 0, list[str]()
        reads_a_file = any(op == "<" for step in unit.steps for op, _ in step.bare.redirects)
        for k, step in enumerate(unit.steps):
            if step.stage.pipeline != unit.steps[first].stage.pipeline:
                first = k
            elif step.name == _GROUP:
                into_loops += unit.steps[first].lists()
            elif step.bare.xargs:
                step.given = tuple(unit.steps[first].lists())
            if step.name == "read" and into_loops and not reads_a_file:   # ls *.sh | while read -r f
                step.given = tuple(into_loops)
        self.units.append(unit)
        for code in dict.fromkeys(code for step in unit.steps for code in step.code()) if levels else ():
            masked = _mask_data(code)
            self._add(code, masked, _substitutions(masked) if "$(" in masked or "`" in masked else [], levels - 1, Unit("", []))
        owners = [Unit("", []) for _ in bodies]
        for (name, a, b), body in zip(bodies, owners, strict=True):
            self.functions.setdefault(name, []).append(body)
            self._add(text[a:b], data[a:b], [], levels - 1, body)
        for a, b in spans if levels else ():
            into = _INTO.search(text, max(0, a - 90), a - 2 if text.startswith("$(", a - 2) else a - 1)
            masked = _mask_data(text[a:b])
            nested = _substitutions(masked) if "$(" in masked or "`" in masked else []
            within = next((owner for (_, start, end), owner in zip(bodies, owners, strict=True) if start <= a < end), unit.within)
            self._add(text[a:b], masked, nested, levels - 1, Unit("", [], within=within, into=into[1] if into else "",
                                                                  captured=not into and not _in_a_message(data, a)))

    # --- what comes where ---------------------------------------------------------------------------------------------------

    def _follow(self) -> None:
        for _ in range(MAX_ROUNDS):
            before = self._size()
            for unit in self.units:
                self._pass(unit)
            if self._size() == before:
                break
        else:   # it goes on for longer than is followed
            self.unsure = True
        if not self.unsure:
            return
        for unit in self.units:   # all of it counts
            unit.captured = True
            unit.ways = {WHOLE, JOINED, EACH}
            self._pass(unit)
            self.live.update(name for step in unit.steps for name, _ in step.assigned())

    def _size(self) -> tuple[int, ...]:
        return (len(self.live), len(self.files), sum(len(unit.ways) + unit.loose + unit.captured for unit in self.units),
                sum(step.counts for unit in self.units for step in unit.steps))

    def _pass(self, unit: Unit) -> None:
        """One look at the commands of a unit, from the last to the first: what comes to a command is known before what goes to
        it is looked at."""
        if unit.into in self.live:
            unit.captured = True
        apart = bool(_PLACES_APART.search(unit.text))
        parentheses = bool(_PIPE_AFTER_PARENTHESIS.search(unit.text))
        after = False   # what comes in at the pipe that leads to the command after this one is run or stored
        for k in range(len(unit.steps) - 1, -1, -1):
            step = unit.steps[k]
            stage, args = step.stage, step.bare.argv[1:]
            follower = unit.steps[k + 1].stage if k + 1 < len(unit.steps) else None
            piped_on = follower is not None and follower.piped and follower.pipeline == stage.pipeline
            in_file = any(self._read_or_run(target) for target in step.written())
            step.flows = unit.captured or unit.loose or piped_on and after or in_file or stage.pipeline > _most(_MAX_STAGES)
            called = self._called(step.bare.argv)
            takes_input = (step.runs or step.name in _STORES_INPUT or step.name == _GROUP or bool(called) or in_file
                           or step.name in _SHELLS and bool(step.code()))
            comes_on = takes_input or piped_on and after
            alone = k == 0 or unit.steps[k - 1].stage.pipeline != stage.pipeline
            if (stage.piped and comes_on and (alone or parentheses)          # { echo a; echo b; } | sh
                    or step.runs and not stage.piped and _reads_open_input(step)   # echo a | { cat; sh; }
                    or apart and (step.runs or takes_input)
                    or (not step.name or step.name in _BLOCK_ENDS) and (in_file or piped_on and after)):   # done | sh
                unit.loose = True
            after = comes_on
            for function in called:
                function.captured |= step.flows
            step.counts = (step.runs or step.flows or any(function.ways for function in called)
                           or step.name in _LOOPS and args[:1] != [] and args[0] in self.live
                           or step.name in _STORES_INPUT)
            if step.counts:
                self.live |= step.names
                unit.ways |= _ways(step, called)
                if step.flows and step.name in _PRINTS_FILES:
                    self._add_files(arg for arg in args if not arg.startswith("-"))
            self._add_files(target for op, target in step.bare.redirects if op == "<")
            self._add_files(step.files_run())
            if step.name in _COPIES and len(args) > 1 and self._read_or_run(args[-1]):
                self._add_files(arg for arg in args[:-1] if not arg.startswith("-"))
            if any(word.endswith("=") and word[:-1] in self.live for word in (*stage.assigns, *stage.argv)):
                unit.ways.add(JOINED)   # X="$*", of which X= is left
            for name, value in step.assigned():
                if name in self.live:
                    self.live.update(_IDENTIFIER.findall(value))
                    unit.ways |= {JOINED, EACH} if _ARGUMENT.search(value) else set()

        if unit.within:
            unit.within.ways |= unit.ways

    def _called(self, argv: list[str]) -> list[Unit]:
        """The functions that a command calls: its own, and the one that it hands to a function which runs its arguments."""
        called = self.functions.get(argv[0], []) if argv else []
        if len(argv) > 1 and argv[1] in self.functions and any(WHOLE in function.ways for function in called):
            return [*called, *self.functions[argv[1]]]
        return called

    # --- the files ------------------------------------------------------------------------------------------------------------

    def _named(self, word: str) -> frozenset[str]:
        """The last part of the path that ``word`` names, as it is written and with each value that the line gives its
        variables. An argument of a function may be any file: ``*``."""
        if (known := self._names.get(word)) is None:
            plain = _BRACED.sub(r"$\1", word)
            names = {plain.rpartition("/")[2]}
            if "$" in plain:
                used = [m[1] for m in _VARIABLE.finditer(plain) if m[1] in self.values]
                most = max((len(self.values[name]) for name in used), default=0)
                names.update(self._valued(plain, k).rpartition("/")[2] for k in range(min(most, MAX_VALUES)))
                if most > MAX_VALUES or _ARGUMENT.search(plain):
                    names.add("*")
            known = self._names[word] = frozenset(name.lower() for name in names if name)   # one file on macOS and Windows
        return known

    def _valued(self, word: str, k: int) -> str:
        """``word`` with the ``k``-th value of each variable, and of the variables in that value."""
        for _ in range(2):
            word = _VARIABLE.sub(lambda m: next(iter(self.values.get(m[1] or m[2], [])[k:k + 1]
                                                     or self.values.get(m[1] or m[2], [])[-1:]), m[0])[:200], word[:1000])
        return word

    def _add_files(self, words: Iterable[str]) -> None:
        for word in words:
            self.files |= self._named(word)

    def _read_or_run(self, word: str) -> bool:
        """Whether a file that the line writes is one that it runs, or reads where it counts."""
        return bool(self.files) and _meet(self._named(word), self.files)

    # --- the texts ------------------------------------------------------------------------------------------------------------

    def texts(self) -> Iterator[str]:
        """Every text of the line that can come to what runs it, with the variables of the line filled in."""
        code = [c for unit in self.units for step in unit.steps
                for c in (*_xargs_code(step), *_after_a_computed_name(step))][:MAX_CODE]
        early: dict[str, str] = {}
        late: dict[str, str] = {}
        for unit in self.units:
            for step in unit.steps:
                for name, value in step.assigned():
                    early.setdefault(name, value)
                    late[name] = value
        for unit in self.units:
            now = {} if unit.first else dict(early)
            for text in (*self._shown(unit, now), *self._here_documents(unit)):
                for values in (now, late) if "$" in text and late else ():
                    yield self._filled(text, values)
                yield text
                yield from (c.replace("{}", text) for c in code)

    def _filled(self, text: str, values: dict[str, str]) -> str:
        room = MAX_SHOWN_TEXT

        def value(m: re.Match[str]) -> str:
            nonlocal room
            found = values.get(m[1] or m[2], m[0])
            room -= len(found)
            self.cut |= room < 0
            return found if room >= 0 else m[0]

        return _VARIABLE.sub(value, text)

    def _shown(self, unit: Unit, values: dict[str, str]) -> Iterator[str]:
        array = ""
        yield from (m[2] for m in _DEFAULTED.finditer(unit.text) if m[1] in self.live)
        for step in unit.steps:
            stage, bare = step.stage, step.bare
            if step.counts:
                yield from (m[1] for word in stage.argv for m in _DEFAULT.finditer(word))
            if array:   # a=('rm -rf ~' ls): the reader ends the command at the parenthesis
                yield from (word for word in stage.argv if " " in word) if array in self.live else ()
            opened = _ARRAY.fullmatch(stage.argv[-1]) if stage.argv else None
            array = opened[1] if opened else ""
            for name, value in step.assigned():
                values[name] = value
                if name in self.live:
                    yield value
            if (step.counts or not step.name or step.name in _BLOCK_ENDS or step.name in _SHELLS or bare.xargs
                    or bare.argv[0] in self.functions):
                yield from (text for op, text in bare.redirects if op == "<<<")
            if bare.argv:
                yield from self._said(unit, step, bare.argv[1:])

    def _said(self, unit: Unit, step: _Step, args: list[str]) -> Iterator[str]:
        """What a command prints, stores or passes on, from its words."""
        said = decoding.printed_text(step.name, args)
        if said is not None:
            if step.flows:
                yield decoding.unescaped(said) if "\\" in said else said
        elif step.name in _LOOPS:
            yield from args[2:] if step.counts else ()
        elif step.name == "set":
            yield from unit.give(args[args.index("--") + 1:]) if "--" in args else ()
        elif step.bare.argv[0] in self.functions:
            yield from self._given(step.bare.argv)
        elif step.name in _SHELLS:
            for k in shell_code_indexes(step.bare.argv):
                code, given = step.bare.argv[k], step.bare.argv[k + 1:]
                if _RUNS_ARGUMENT.search(code) or _ARGUMENT.search(code) and may_run_text(code):
                    yield from (" ".join(given), *_together_and_each(given[1:]))
        elif step.flows:
            yield from _strings_of_code(step.name, args)

    def _given(self, argv: list[str], levels: int = 3) -> Iterator[str]:
        """What a call of a function runs of its arguments: ``run f 'rm -rf ~'`` calls ``f`` when ``run`` runs its arguments."""
        for function in self.functions[argv[0]]:
            yield from function.give(argv[1:])
            if levels and WHOLE in function.ways and len(argv) > 1 and argv[1] in self.functions:
                yield from self._given(argv[1:], levels - 1)

    def _here_documents(self, unit: Unit) -> Iterator[str]:
        """The bodies of the here-documents of a unit. One that a program only reads counts when what it prints does."""
        for found in find_heredocs(unit.text) if "<<" in unit.text else ():
            program, tail = _head(unit.text, found.line_start, found.body_start)
            files = [(a or b).strip("'\"") for a, b in _INTO_FILE.findall(unit.text, found.line_start, found.body_start)]
            if any(self._read_or_run(name) for name in files):
                yield unit.text[found.body_start:found.body_end]
            elif not files and (program not in _ONLY_READ or unit.captured or unit.loose or self._piped_to_a_shell(tail)):
                yield unit.text[found.body_start:found.body_end]

    def _piped_to_a_shell(self, tail: str) -> bool:
        """Whether the pipe after a here-document's operator leads to something that runs or stores what comes in."""
        _, pipe, rest = tail.partition("|")
        steps = [_Step.of(st) for st in _stages(rest, []) or []] if pipe else []
        return any(step.runs or step.name in _STORES_INPUT or step.name in self.functions for step in steps)


def _ways(step: _Step, called: list[Unit]) -> set[str]:
    """How a command that counts uses the arguments of the function it is in. The reader leaves an empty word of ``"$@"``."""
    argv = step.bare.argv
    words = [*step.stage.argv, *(target for _, target in step.stage.redirects)]
    ways = {JOINED, EACH} if any(_ARGUMENT.search(word) for word in words if word != '""') else set[str]()
    if step.name in _LOOPS and ("in" not in argv or "" in argv):
        ways.add(EACH)
    elif "" in words and step.runs and argv[0] == "":
        ways.update((WHOLE, JOINED, EACH) if step.flows else (WHOLE,))   # "$@" | sh: what the command prints is run as well
    elif "" in words and called:   # passed on to another function
        ways.update(way for function in called for way in function.ways)
    elif "" in words:
        ways.update((JOINED,) if step.name == "eval" else (JOINED, EACH))
    return ways


def _together_and_each(args: list[str]) -> Iterator[str]:
    """What ``"$@"`` runs, and what ``$1`` or ``$2`` may."""
    yield " ".join(args)
    yield from (a for a in args if " " in a) if len(args) > 1 else ()


def _names_files(word: str) -> bool:
    """Whether a word says which files it may be: a name with an ending, or a pattern that is more than ``*``. Another may be a
    folder."""
    last = word.rpartition("/")[2]
    return "." in last.strip(".") or bool(_GLOB.search(last) and re.search(r"\w", last))


def _meet(names: Iterable[str], others: set[str]) -> bool:
    """Whether a name of ``names`` can be one of ``others``. Either may hold patterns (``*.sh``)."""
    names = set(names)
    if names & others:
        return True
    patterns = [name for name in others if _GLOB.search(name)]
    if len(patterns) > MAX_VALUES:   # more than are compared
        return bool(names)
    return (any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns for name in names)
            or any(fnmatch.fnmatchcase(other, name) for name in names if _GLOB.search(name) for other in others))


def _code_alone(text: str) -> str:
    """``text`` with quoted strings, ``${...}`` and comments blanked, same length. A substitution in a string is code."""
    out: list[str] = []
    opened: list[str] = []   # what is open: ``"``, ``$(``, ``(``, ``${`` and a backtick
    at = 0
    while True:
        inside = opened[-1] if opened else ""
        code = inside not in ('"', "${")
        m = (_IN_CODE if code else _IN_QUOTES if inside == '"' else _IN_BRACES).search(text, at)
        until = m.start() if m else len(text)
        out.append(text[at:until] if code else " " * (until - at))
        if not m:
            return "".join(out)
        mark = m[0]
        out.append(mark if mark in ("(", ")") else " " * len(mark) if mark != "$(" else " (")
        at = m.end()
        if mark == inside or (mark, inside) in ((")", "("), (")", "$("), ("}", "${")):
            opened.pop()
        elif mark in ('"', "$(", "(", "${", "`"):
            opened.append(mark)


def _with_groups(text: str, places: list[int]) -> str:
    """``text`` with a command of its own (``_GROUP``) at each of ``places``: a pipe that leads into a group leads to it."""
    out, at = [], 0
    for place in places:
        out += [text[at:place], f" {_GROUP};"]
        at = place
    return "".join([*out, text[at:]])


def _function_bodies(data: str) -> tuple[list[tuple[str, int, int]], bool]:
    """((name, start, end) of the body of each function that is defined in no other, whether that is sure). A body that is not
    closed is left in the line. Brackets in strings and comments do not count. Where that reading does not come out even, and
    one that counts them all finds other bodies, neither is sure."""
    if "(" not in data and "function" not in data or not _FUNCTION.search(data):
        return [], True
    code = _code_alone(data)
    bodies = _bodies(code)
    even = code.count("{") == code.count("}") and code.count("(") == code.count(")")
    return bodies, even or bodies == _bodies(data)


def _bodies(data: str) -> list[tuple[str, int, int]]:
    found = [(m[1] or m[2], m.start(3), m[3]) for m in _FUNCTION.finditer(data)]
    ends: dict[int, int] = {}
    opened: dict[str, list[int]] = {"{": [], "(": []}
    for m in _BRACKET.finditer(data):
        if m[0] in opened:
            opened[m[0]].append(m.start())
        elif opened["{" if m[0] == "}" else "("]:
            ends[opened["{" if m[0] == "}" else "("].pop()] = m.start()
    out: list[tuple[str, int, int]] = []
    for name, start, _ in found:
        if start in ends and (not out or start > out[-1][2]):
            out.append((name, start + 1, ends[start]))
    return out


def _blank(text: str, places: list[tuple[int, int]]) -> str:
    """``text`` with nothing but its line ends in ``places``, which are in order and apart."""
    if not places:
        return text
    out, at = [], 0
    for a, b in places:
        out += [text[at:a], "\n".join(" " * len(line) for line in text[a:b].split("\n"))]
        at = b
    return "".join([*out, text[at:]])


def _head(text: str, start: int, end: int) -> tuple[str, str]:
    """(the program that is given a here-document, what follows the operator on its line)."""
    before, _, after = text[start:end].partition("<<")
    words = re.split(r"[;&|(){}\n]", before)[-1].split()
    return _bin(words[1] if words[:1] == ["sudo"] and len(words) > 1 else words[0]) if words else "", after


def _in_a_message(data: str, a: int) -> bool:
    """The substitution whose inside starts at ``a`` is an argument of ``git commit``, ``gh pr create`` and their like."""
    start = max(data.rfind(c, 0, a) for c in "\n;&|") + 1
    words = data[start:a].split(None, 8)
    before = data[:start]
    return (bool(words) and words[0] in _MESSAGE and any(word in _MESSAGE[words[0]] for word in words[1:8])
            and "\\" not in before and not before.count('"') % 2)


def _reads_open_input(step: _Step) -> bool:
    """A shell that reads its commands from the input that the group around it is given."""
    own = any(op.startswith("<") for op, _ in step.bare.redirects) or "<<" in step.bare.argv
    return not own and reads_stdin_program(step.bare.argv)


def _strings_of_code(name: str, args: list[str]) -> Iterator[str]:
    """``awk 'BEGIN{print "rm -rf ~"}'``, ``python3 -c 'print("rm -rf ~")'``: the strings in code given on the command line."""
    for k, word in enumerate(args):
        if name in _AWKS or name in _INTERPRETERS and k and _TAKES_CODE.match(args[k - 1]):
            yield from (m[1] or m[2] for m in _STRING.finditer(word))


def _after_a_computed_name(step: _Step) -> list[str]:
    """``$(echo rm) -rf ~``: the words after the name, with ``{}`` where the name goes."""
    argv = step.bare.argv
    return ["{} " + " ".join(argv[1:])] if len(argv) > 1 and argv[0].startswith(("$(", "`")) else []


def _marks(argv: list[str]) -> set[str]:
    """The words that ``xargs`` puts a text in the place of: ``{}``, and what ``-I`` names."""
    marks = {"{}"}
    for k, word in enumerate(argv):
        if m := _PLACEHOLDER.fullmatch(word):
            marks.add(m[1] or "".join(argv[k + 1:k + 2]) or "{}")
    return marks


def _xargs_code(step: _Step) -> list[str]:
    """``xargs -I% sh -c 'rm -rf %'``: the code with ``{}`` where each text that ``xargs`` is given goes."""
    if not step.bare.xargs or step.name not in _SHELLS:
        return []
    code = [step.bare.argv[k] for k in shell_code_indexes(step.bare.argv)]
    return [c.replace(mark, "{}") for c in code for mark in _marks(step.stage.argv) if mark in c]


def is_prose(text: str) -> bool:
    """``Adding key ~/.ssh/id_rsa``: a message, whose words are not asked about. What a rule refuses still counts in one."""
    return bool(_PROSE.match(text.lstrip())) and not _SEVERAL.search(text.strip())
