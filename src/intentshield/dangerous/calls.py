"""A command line with the arguments of its functions, its positional parameters and its arrays filled in.

``clean() { rm -rf "$1"; }; clean ~`` names what it removes only where the function is called, ``set -- ~; rm -rf "$1"`` and
``bash -c 'rm -rf "$1"' _ ~`` name it in another command, and ``a=(--force); git push "${a[@]}" origin main`` hides an option in
an array. ``filled_in`` writes such a line out: each call of a function that the line defines becomes the function's body with the
arguments in it, and each use of a parameter or an array becomes the words it stands for. The rules read the result besides the
line itself, and the stricter verdict counts, so what is not understood here changes nothing. All lines written out for one call
share an allowance (``allowance``): when it is used up, the call is asked about.

A word whose value comes from a command that runs (``"$(mktemp -d)"``) is left as it is, and so is a function that calls itself
after its first call.
"""
from __future__ import annotations

import re
import shlex
from bisect import bisect_left
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from itertools import accumulate

from intentshield.shell.heredocs import find_heredocs

from .core import _bin
from .parsing import _ASSIGN, _SHELLS, shell_code_indexes

_MAX_BRACKETS = 25   # brackets and substitutions inside each other; no ordinary command has as many
_MAX_ROUNDS = 12     # functions that call functions
_MAX_WORK = 3_000_000   # characters and uses looked at to write out the lines of one call
_MAX_WRITTEN = 300_000  # characters of such lines that the rules read
_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "time", "done", "fi", "esac"})
_LOOPS = re.compile(r"\b(?:while|until|for)\b")
_WORTH_READING = re.compile(r"\$(?:[0-9@*]|\{(?:[0-9@*]|\w{1,60}\[))|=\(|\bfor[ \t]+\w{1,60}[ \t]*[;\n]")
# ${x%/}, ${x,,} and, when the line gives x a value, ${x:-other}: for the rules this is ${x} (see ``respelled``)
_SAME_VALUE = re.compile(r"\$\{(\w{1,60}(?:\[[\d@*]{1,2}\])?)(?:%%?/|,,?|\^\^?|(:?[-=])[^{}\"'`$]{0,1000})\}")
_SET = re.compile(r"(?<![\w$\"'{-])(?:for[ \t]+([A-Za-z_]\w{0,59})\b|([A-Za-z_]\w{0,59})(?:\[\d{1,2}\])?\+?=(?![\"']?\$\{\2\b))")
_ELEMENT = re.compile(r"([A-Za-z_]\w{0,59})\[(\d{1,2})\]=")
_INDEX = re.compile(r"\[\d{1,2}\]=")
_INDEXES = re.compile(r"[(\s]\[\d{1,2}\]=")
_REDIRECT = re.compile(r"\d{0,2}(?:&>>?|>>|>\||>&|<<<|<<-?|<&|<>|<(?!\()|>(?!\())")
_PARAMETER = re.compile(r"\$(?:([1-9@*])|\{([1-9]\d?|[@*])(?:(:?[-=+?])([^{}\"'`$]*|\$\{?HOME\}?[^{}\"'`$]*))?\}|"
                        r"\{([@*]):(\d{1,2})\})")
_ARRAY = re.compile(r"\$\{([A-Za-z_]\w{0,60})\[([@*]|\d{1,4})\](?::(\d{1,3}))?\}")
_PLAIN_VARIABLE = re.compile(r"\$(?:([A-Za-z_]\w{0,60})|\{([A-Za-z_]\w{0,60})\})")
_NAME = re.compile(r"[\w.:-]{1,80}")
_NO_ARGUMENTS = re.compile(r"\([ \t]*\)")
_AFTER_BRACE = ("", *" \t\n;&|)<>")
_LEFT_ALONE = re.compile(r"\$\(|`|\$\{?[1-9@*#]|\$\{\w{1,60}\[|[<>]\(")   # in a word: its value is not in the line
_SPLIT_FREELY = re.compile(r"[\w\s./~$@%+=:,{}*?\[\]-]*")


class _Unread(Exception):
    """The line cannot be read here: a quote or a bracket that is not closed."""


class _TooLong(Exception):
    """The line would become too long, or has too many brackets inside each other."""


class _Spent(Exception):
    """The allowance of the call is used up."""


# The variables that ``respelled`` wrote another way, in the reading of that line: only then ``a[1]=x`` is followed too.
RESPELLED: ContextVar[frozenset[str] | None] = ContextVar("intentshield_calls_respelled", default=None)
_LEFT: ContextVar[list[int] | None] = ContextVar("intentshield_calls_left", default=None)   # of the work, of the characters


def allowance() -> Token[list[int] | None]:
    """Begin a call. Pass what it returns to ``finish``."""
    return _LEFT.set([_MAX_WORK, _MAX_WRITTEN])


def finish(token: Token[list[int] | None]) -> None:
    _LEFT.reset(token)


def _spend(amount: int, of: int = 0) -> None:
    left = _LEFT.get()
    if left is not None:
        left[of] -= amount
        if left[of] < 0:
            raise _Spent


@dataclass
class _Use:
    """A place where a parameter or an array is used."""
    start: int
    end: int
    quoted: bool          # it stands inside double quotes
    owner: int            # the function it stands in (an index), or -1
    many: bool = False    # ``$@``, ``$*``, ``${a[@]}``: all words
    number: int = 0       # the parameter, or the first of ``${@:2}``
    array: str = ""
    index: int = 0        # of an array: the element, or the first of ``${a[@]:1}``
    operator: str = ""    # ``:-`` and the like
    other: str = ""       # what follows the operator
    loop: bool = False    # ``for x; do``: the words of the loop are to be written here


@dataclass
class _Command:
    start: int
    owner: int
    words: list[tuple[int, int]] = field(default_factory=list)
    first: int = 0        # where its first word stands: after the assignments
    end: int = 0          # after its last word that is no redirect


@dataclass
class _Function:
    name: str
    start: int            # of the definition
    body: tuple[int, int]
    end: int
    owner: int


@dataclass
class _Array:
    name: str
    adds: bool
    words: list[tuple[int, int]]
    end: int
    owner: int
    at: int = -1          # ``a[2]=x``: the index


@dataclass
class _Reading:
    """Where the reader of a list of commands is."""
    command: _Command | None = None
    pending: str = ""       # the function whose body comes next, and where its definition starts
    began: int = 0
    cases: int = 0          # ``case x in a) ...;; esac``: how many are open
    pattern: bool = False   # a pattern of one comes next, and the bracket after it closes nothing


class _Text:
    """What a line consists of: its commands, functions, arrays and uses, each in the order in which they stand there."""

    def __init__(self, text: str) -> None:
        if "<<" in text:    # a here-document is data, where a quote opens nothing
            chars = list(text)
            for doc in find_heredocs(text):
                if doc.terminated:
                    chars[doc.body_start:doc.end] = [c if c == "\n" else " " for c in chars[doc.body_start:doc.end]]
            text = "".join(chars)
        _spend(len(text))
        self.text = text
        self.commands: list[_Command] = []
        self.functions: list[_Function] = []
        self.arrays: list[_Array] = []
        self.uses: list[_Use] = []
        self.names: set[str] = set()      # of the arrays
        self.owner = -1
        self.ticks = False    # between backticks, where another one closes
        self._list(0, "", 0)
        self.uses = sorted((u for u in self.uses if not u.array or u.array in self.names), key=lambda u: u.start)
        self.uses_of: dict[int, list[_Use]] = {}
        self.commands_of: dict[int, list[_Command]] = {}
        self.defined: dict[str, list[int]] = {}    # the functions of a name, by their number, those defined in no other
        for use in self.uses:
            self.uses_of.setdefault(use.owner, []).append(use)
        for command in self.commands:
            if command.words:
                self.commands_of.setdefault(command.owner, []).append(command)
        for k, function in enumerate(self.functions):
            if function.owner < 0:
                self.defined.setdefault(function.name, []).append(k)

    def _list(self, i: int, until: str, depth: int) -> int:
        """Reads commands from ``i`` to the bracket ``until`` and returns the index after it."""
        if depth > _MAX_BRACKETS:
            raise _TooLong
        text, n = self.text, len(self.text)
        now = _Reading()
        while i < n:
            c = text[i]
            if c in " \t":
                i += 1
            elif c == "\\" and text.startswith("\\\n", i):
                i += 2
            elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|()"):
                end = text.find("\n", i)
                i = n if end < 0 else end
            elif c == ")" and (now.pattern or now.command and self._opens_case(now.command)):
                now.cases += not now.pattern
                now.command, now.pattern = None, False
                i += 1
            elif c == until and (c != "}" or now.command is None and text[i + 1:i + 2] in _AFTER_BRACE):
                self._finish(now.command)
                return i + 1
            elif m := _REDIRECT.match(text, i):
                i = self._redirect(m, depth)
            elif c in ";|\n&)":
                i = self._separator(now, i)
            elif c == "(" or c == "{" and now.pending and now.command is None:
                i = self._bracket(now, i, depth)
            else:
                i = self._next_word(now, i, depth)
        if until:
            raise _Unread
        self._finish(now.command)
        return n

    def _separator(self, now: _Reading, i: int) -> int:
        if now.command and self._opens_case(now.command):
            now.cases, now.pattern = now.cases + 1, True
        else:
            self._finish(now.command)
            if now.cases and self.text.startswith((";;", ";&"), i):
                i, now.pattern = i + 1, True
        now.command = None
        return i + 1

    def _bracket(self, now: _Reading, i: int, depth: int) -> int:
        """A ``(`` or, where the body of a function comes, a ``{``."""
        words = now.command.words if now.command else []
        if now.command and len(words) == 1 and (m := _NO_ARGUMENTS.match(self.text, i)):
            now.pending, now.began, now.command = self.text[slice(*words[0])], now.command.start, None
            return m.end()
        if self.text.startswith("((", i) and now.command is None:
            return self._arithmetic(i + 2)
        if now.pending:
            name, now.pending = now.pending, ""
            return self._body(name, now.began, i, ")" if self.text[i] == "(" else "}", depth)
        return self._list(i + 1, ")", depth + 1)

    def _next_word(self, now: _Reading, i: int, depth: int) -> int:
        end = self._word(i, depth)
        word = self.text[i:end]
        if word.endswith("=") and self.text.startswith("(", end) and _ASSIGN.match(word):
            now.command = now.command or _Command(i, self.owner, first=end)
            now.command.end = end = self._array(word, end + 1, depth)
        elif now.command is None and word in _KEYWORDS:
            if word == "esac" and now.cases:
                now.cases, now.pattern = now.cases - 1, False
        elif now.command is None and word == "function" and (name := _NAME.match(self.text, _after_blanks(self.text, end))):
            now.pending, now.began, end = name[0], i, name.end()
            if m := _NO_ARGUMENTS.match(self.text, _after_blanks(self.text, end)):
                end = m.end()
        else:
            if RESPELLED.get() is not None and not (now.command and now.command.words) and (m := _ELEMENT.match(word)):
                self.arrays.append(_Array(m[1], False, [(i + m.end(), end)], end, self.owner, int(m[2])))
                self.names.add(m[1])
            command = now.command = now.command or _Command(i, self.owner)
            if command.words or not _ASSIGN.match(word):
                command.first = command.first if command.words else i
                command.words.append((i, end))
            command.end = end
        return end

    def _opens_case(self, command: _Command) -> bool:
        words = command.words
        return len(words) > 2 and self.text[slice(*words[0])] == "case" and self.text[slice(*words[2])] == "in"

    def _finish(self, command: _Command | None) -> None:
        if command is None:
            return
        self.commands.append(command)
        words = [self.text[a:b] for a, b in command.words[:3]]
        if len(words) == 2 and words[0] == "for":    # for x; do: the loop over "$@"
            end = command.words[1][1]
            self.uses.append(_Use(end, end, False, command.owner, many=True, number=1, loop=True))

    def _body(self, name: str, began: int, i: int, closing: str, depth: int) -> int:
        owner, self.owner = self.owner, len(self.functions)
        function = _Function(name, began, (i + 1, i + 1), i + 1, owner)
        self.functions.append(function)
        end = self._list(i + 1, closing, depth + 1)
        function.body, function.end, self.owner = (i + 1, end - 1), end, owner
        return end

    def _array(self, word: str, i: int, depth: int) -> int:
        """The words of ``NAME=(...)`` from ``i``."""
        text, words = self.text, list[tuple[int, int]]()
        while i < len(text) and text[i] != ")":
            if text[i] in " \t\n":
                i += 1
            elif text[i] == "#":
                end = text.find("\n", i)
                i = len(text) if end < 0 else end
            elif text[i] in ";&|<>(":
                raise _Unread
            else:
                end = self._word(i, depth)
                index = _INDEX.match(text, i, end) if RESPELLED.get() is not None else None   # ([0]=x [1]=y)
                words.append((index.end() if index else i, end))
                i = end
        if i >= len(text):
            raise _Unread
        name = re.split(r"[+=\[]", word, maxsplit=1)[0]
        self.arrays.append(_Array(name, word.endswith("+="), words, i + 1, self.owner))
        self.names.add(name)
        return i + 1

    def _redirect(self, m: re.Match[str], depth: int) -> int:
        i = _after_blanks(self.text, m.end())
        if i < len(self.text) and self.text[i] not in "\n;|&()<>":
            return self._word(i, depth)
        return i

    def _arithmetic(self, i: int) -> int:
        end = self.text.find("))", i)
        if end < 0:
            raise _Unread
        return end + 2

    def _word(self, i: int, depth: int) -> int:
        """The end of the word that starts at ``i``. At least one character is read."""
        text, n, start = self.text, len(self.text), i
        while i < n:
            c = text[i]
            if c == "\\":
                i += 2
            elif c == "'" or c == "$" and text.startswith("$'", i):
                i = self._single(i + 1) if c == "'" else self._ansi(i + 2)
            elif c == '"':
                i = self._double(i + 1, depth)
            elif c == "`" and self.ticks:
                break
            elif c in "$`":
                i = self._expansion(i, False, depth)
            elif c in "<>" and i == start and text.startswith("(", i + 1):
                i = self._list(i + 2, ")", depth + 1)
            elif c in " \t\n;&|<>()":
                break
            else:
                i += 1
        if i > n:
            raise _Unread
        return max(i, start + 1)

    def _single(self, i: int) -> int:
        end = self.text.find("'", i)
        if end < 0:
            raise _Unread
        return end + 1

    def _ansi(self, i: int) -> int:
        while i < len(self.text) and self.text[i] != "'":
            i += 2 if self.text[i] == "\\" else 1
        if i >= len(self.text):
            raise _Unread
        return i + 1

    def _double(self, i: int, depth: int) -> int:
        text, n = self.text, len(self.text)
        while i < n and text[i] != '"':
            i = i + 2 if text[i] == "\\" else self._expansion(i, True, depth) if text[i] in "$`" else i + 1
        if i >= n:
            raise _Unread
        return i + 1

    def _expansion(self, i: int, quoted: bool, depth: int) -> int:
        """The end of what the ``$`` or the backtick at ``i`` starts."""
        text = self.text
        if text[i] == "`":
            self.ticks = True
            end = self._list(i + 1, "`", depth + 1)
            self.ticks = False
            return end
        if text.startswith("$((", i):
            return self._arithmetic(i + 3)
        if text.startswith("$(", i):
            return self._list(i + 2, ")", depth + 1)
        if m := _PARAMETER.match(text, i):
            which = m[1] or m[2] or m[5]
            many = which in "@*"
            number = int(m[6] or 1) if many else int(which)
            self.uses.append(_Use(i, m.end(), quoted, self.owner, many, number, operator=m[3] or "", other=m[4] or ""))
            return m.end()
        if m := _ARRAY.match(text, i):
            many = m[2] in "@*"
            self.uses.append(_Use(i, m.end(), quoted, self.owner, many, array=m[1], index=int(m[3] or 0) if many else int(m[2])))
            return m.end()
        if m := _PLAIN_VARIABLE.match(text, i):   # $a is ${a[0]} of an array; thrown away when there is none of that name
            self.uses.append(_Use(i, m.end(), quoted, self.owner, array=m[1] or m[2]))
            return m.end()
        if text.startswith("${", i):
            return self._braces(i + 2, depth)
        return i + 1

    def _braces(self, i: int, depth: int) -> int:
        if depth > _MAX_BRACKETS:
            raise _TooLong
        text, n = self.text, len(self.text)
        while i < n and text[i] != "}":
            c = text[i]
            if c == "\\":
                i += 2
            elif c == '"':
                i = self._double(i + 1, depth + 1)
            elif c in "$`":
                i = self._expansion(i, True, depth + 1)
            else:
                i += 1
        if i >= n:
            raise _Unread
        return i + 1


def _after_blanks(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t":
        i += 1
    return i


def _value(word: str) -> str:
    """The text of a word as it stands inside double quotes."""
    if '"' not in word and "'" not in word and "\\" not in word:
        return word
    out, i = list[str](), 0
    while i < len(word):
        c = word[i]
        if c == "'":
            end = word.find("'", i + 1)
            out.append(re.sub(r'(["\\$`])', r"\\\1", word[i + 1:end if end > 0 else len(word)]))
            i = (end if end > 0 else len(word)) + 1
        elif c == '"':
            i += 1
        else:
            out.append(word[i:i + 2] if c == "\\" and word[i + 1:i + 2] in ('"', "\\", "$", "`") else "" if c == "\\" else c)
            i += 2 if c == "\\" and word[i + 1:i + 2] in ('"', "\\", "$", "`") else 1
    return "".join(out)


def _written(use: _Use, words: list[str], text: str) -> tuple[int, int, str] | None:
    """(start, end, text): what takes the place of ``use`` when it stands for ``words``. None: it stays."""
    if any(_LEFT_ALONE.search(w) for w in words):
        return None
    start, end = use.start, use.end
    if use.loop:
        return start, end, " in " + " ".join(words)
    alone = use.quoted and text[start - 1:start] == '"' and text[end:end + 1] == '"' and text[start - 2:start - 1] != "\\"
    if alone:
        return start - 1, end + 1, " ".join(words) if words else "" if use.many else '""'
    if use.quoted:
        return start, end, " ".join(map(_value, words))
    freely = [v if " " in v and _SPLIT_FREELY.fullmatch(v) else w for w, v in ((w, _value(w)) for w in words)]
    return start, end, " ".join(freely)


def _parameter(use: _Use, given: list[str], text: str, whole: bool, gone: int = 0) -> tuple[int, int, str] | None:
    """What takes the place of a parameter when the arguments are ``given``, without the first ``gone``. ``whole``: which of them
    it is cannot be told (a loop with a ``shift``), so all take its place."""
    first = gone + use.number - 1
    if use.many or whole and use.number <= len(given):
        words = given[first:] if use.many else given
        _spend(len(words))
    else:
        words = given[first:first + 1]
    there = bool(words) and (words != ['""'] and words != ["''"] or not use.operator.startswith(":"))
    if use.operator.endswith("?") and not there:
        return None
    if use.operator.endswith(("-", "=")) and not there or use.operator.endswith("+") and there:
        words = [use.other]
    elif use.operator.endswith("+"):
        words = []
    return _written(use, words, text)


class _Edits:
    """What is written in the place of what, in one text. It may not grow past what is read of a command."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.size = len(text)
        self.places: list[tuple[int, int, str]] = []

    def add(self, start: int, end: int, new: str) -> None:
        self.size += len(new) - (end - start)
        _spend(len(new))
        if self.size > 2 * _MAX_WRITTEN:
            raise _TooLong
        self.places.append((start, end, new))

    def made(self, start: int, end: int) -> str:
        """``text[start:end]`` with the edits in it. One that stands inside another is left out."""
        out, at = list[str](), start
        for a, b, new in sorted(self.places):
            if a >= at and b <= end:
                out += [self.text[at:a], new]
                at = b
        return "".join([*out, self.text[at:end]])


def _filled_body(text: str, read: _Text, owner: int, span: tuple[int, int], given: list[str], keep_missing: bool = False) -> str:
    """The commands in ``span`` (the body of the function ``owner``, or a whole text) as they run with the arguments ``given``."""
    edits = _Edits(text)
    named = [(c, text[slice(*c.words[0])]) for c in read.commands_of.get(owner, [])]
    stop = min((c.end for c, name in named if name == "set" and len(c.words) > 1
                and text[slice(*c.words[1])] in ("--", "-")), default=span[1])
    shifts = sorted((c.first, _count(text, c), c.end) for c, name in named if name == "shift")
    places, sums = [at for at, _, _ in shifts], [0, *accumulate(count for _, count, _ in shifts)]
    whole = bool(shifts) and bool(_LOOPS.search(text, *span)) and len(given) > 1
    uses = read.uses_of.get(owner, [])
    _spend(len(named) + len(uses))
    for use in uses:
        if use.array or use.start >= stop:
            continue
        gone = 0 if whole else sums[bisect_left(places, use.start)]
        if keep_missing and not use.many and not use.operator and use.number > len(given) - gone:
            continue
        if edit := _parameter(use, given, text, whole, gone):
            edits.add(*edit)
    for at, _, end in shifts:
        edits.add(at, end, ":")
    return edits.made(*span)


def _count(text: str, command: _Command) -> int:
    word = text[slice(*command.words[1])] if len(command.words) > 1 else "1"
    return int(word) if word.isdecimal() and len(word) < 4 else 1


def _calls_itself(read: _Text) -> set[str]:
    """The functions that come to call themselves, through others or not (and those that stand between two such)."""
    names = {f.name for f in read.functions}
    calls: dict[str, set[str]] = {name: set() for name in names}
    callers: dict[str, set[str]] = {name: set() for name in names}
    for command in read.commands:
        if command.owner >= 0:
            caller = read.functions[command.owner].name
            for word in command.words[:4]:
                if (called := read.text[slice(*word)]) in names:
                    calls[caller].add(called)
                    callers[called].add(caller)
    for one, other in ((calls, callers), (callers, calls)):    # what calls nothing that is left, or is called by nothing, goes
        todo = [name for name, to in one.items() if not to]
        while todo:
            name = todo.pop()
            names.discard(name)
            for near in other.pop(name, ()):
                if near in one:
                    one[near].discard(name)
                    if not one[near]:
                        todo.append(near)
            one.pop(name, None)
    return names


def _in_place(read: _Text) -> set[int]:
    """Where commands are filled in where they stand: the line itself (-1), and the functions that use no argument and no array,
    which do the same at each call."""
    varied = {u.owner for u in read.uses}
    for k, function in enumerate(read.functions):
        if function.owner in varied:    # defined in a function that is written out at its calls
            varied.add(k)
    return {-1, *range(len(read.functions))} - (varied - {-1})


def _shell_code(text: str, command: _Command) -> list[tuple[int, int, str]]:
    """``bash -c 'rm -rf "$1"' _ ~``, also after ``find -exec``: the code with its arguments in it, and written out itself (the
    reader of such code drops a ``$@``)."""
    words = [text[a:b] for a, b in command.words]
    k = next((k for k, w in enumerate(words) if _bin(w) in _SHELLS and k + 2 < len(words)), None)
    if k is None:
        return []
    last = next((j for j in range(k + 1, len(words)) if words[j] in (r"\;", "';'", '";"', "+")), len(words))
    codes = shell_code_indexes(words[k:last])
    if not codes:
        return []
    at = k + codes[0]
    if _LEFT_ALONE.search(words[at]) and not words[at].startswith("'"):
        return []
    try:
        written = code = "".join(shlex.split(words[at]))
        read = _Text(code)
    except (ValueError, _Unread, _TooLong):
        return []
    zero, given = words[at + 1:at + 2], words[at + 2:last]
    if zero and "$0" in code and not _LEFT_ALONE.search(zero[0]):
        code = code.replace('"$0"', zero[0]).replace("$0", _value(zero[0]))
        read = _Text(code)
    filled = _filled_body(code, read, -1, (0, len(code)), given, keep_missing=True) if zero else code
    try:
        filled = _filled(filled) or filled if _WORTH_READING.search(filled) else filled
    except (_Unread, _TooLong):
        pass
    if filled == written and not given:
        return []
    return [(command.words[at][0], command.words[last - 1][1], shlex.quote(filled))]


def _round(text: str, done: set[str]) -> str:
    """``text`` with one level of its calls, parameters and arrays filled in. ``done``: the functions that call themselves and
    have been written out."""
    read = _Text(text)
    recursive = _calls_itself(read) if read.functions else set[str]()
    live = _in_place(read)
    edits = _Edits(text)
    written = set[str]()
    arrays: dict[str, list[str]] = {}
    given: list[str] | None = None
    waits = False    # the arguments of the last ``set --`` are filled in first
    events: list[tuple[int, int, _Use | _Array | _Command]] = [
        *((u.start, 0, u) for u in read.uses if u.owner < 0), *((a.end, 1, a) for a in read.arrays if a.owner in live),
        # ``set -- -rf "$1"`` takes effect after its own words
        *((c.end if text[slice(*c.words[0])] == "set" else c.first, 2, c) for c in read.commands if c.owner in live and c.words)]
    whole = bool(_LOOPS.search(text)) and any(text[slice(*c.words[0])] == "shift" for c in read.commands_of.get(-1, []))
    starts = [u.start for u in read.uses]
    changed: list[int] = []    # where the uses that were filled in stand
    for _, _, event in sorted(events, key=lambda e: (e[0], e[1])):
        if isinstance(event, _Use):
            edit = None
            if event.array:
                if event.array in arrays:
                    words = arrays[event.array]
                    edit = _written(event, words[event.index:] if event.many else words[event.index:event.index + 1], text)
            elif given is not None and not waits:
                edit = _parameter(event, given, text, whole and len(given) > 1)
            if edit:
                edits.add(*edit)
                changed.append(event.start)
        elif isinstance(event, _Array):
            words = [text[a:b] for a, b in event.words]
            if any(a <= at < b for at in changed[-len(words) - 1:] for a, b in event.words):
                arrays.pop(event.name, None)    # its own words are filled in first
            elif event.at >= 0:
                held = arrays.get(event.name, [])
                held = [*held, *["''"] * (event.at + 1 - len(held))]
                arrays[event.name] = [*held[:event.at], *words, *held[event.at + 1:]]
            else:
                arrays[event.name] = [*arrays.get(event.name, []), *words] if event.adds else words
        else:
            words = [text[a:b] for a, b in event.words]
            name = words[0]
            at = bisect_left(starts, event.first)
            within = any((u.array in arrays if u.array else given is not None) and u.owner < 0
                         for u in read.uses[at:bisect_left(starts, event.end)])
            k = _defined(read, name, event.start)
            called = k is not None and k not in live    # one that is live is read where it stands
            if event.owner >= 0 and name in ("set", "shift"):
                continue
            if name == "set" and words[1:2] in (["--"], ["-"]):
                given, waits = words[2:], within
            elif name == "shift" and given is not None:
                given = given[_count(text, event):]
            elif within:
                continue
            elif k is not None and called and name not in done:
                body = _filled_body(text, read, k, read.functions[k].body, words[1:])
                before = "; ".join(text[event.start:event.first].split())
                edits.add(event.start, event.end, f"{before}{'; ' if before else ''}{{ {body}\n}}")
                if name in recursive:
                    written.add(name)
            else:
                for edit in _shell_code(text, event):
                    edits.add(*edit)
    done |= written
    return edits.made(0, len(text)) if edits.places else text


def _defined(read: _Text, name: str, at: int) -> int | None:
    """The number of the function that ``name`` is at ``at``: the last one defined before, or else the first."""
    if not (found := read.defined.get(name)):
        return None
    return found[max(bisect_left(found, at, key=lambda k: read.functions[k].start) - 1, 0)]


def _without_functions(text: str) -> str:
    """``text`` without the functions that were written out at their calls. The rules read those in the line itself."""
    read = _Text(text)
    live = _in_place(read)
    edits = _Edits(text)
    for k, function in enumerate(read.functions):
        if k not in live:
            edits.add(function.start, function.end, ":")
    return edits.made(0, len(text))


def _filled(command: str) -> str | None:
    """The line with its calls written out. None: it is too long, or the functions call each other for longer than is followed."""
    text, done = command, set[str]()
    for _ in range(_MAX_ROUNDS):
        try:
            after = _round(text, done)
        except _TooLong:
            return None
        if after == text:
            return _without_functions(text)
        if len(after) > _MAX_WRITTEN:
            return None
        text = after
    return None


def respelled(command: str) -> tuple[str, frozenset[str]] | None:
    """(``command`` with ``${x%/}``, ``${x,,}`` and ``${x:-other}`` written ``${x}``, those variables), for one more reading.
    ``${x:-other}`` only after the line gave ``x`` a value: the other value is read in the line itself. None when there is nothing
    to read again."""
    first, names = dict[str, int](), set[str]()
    for m in _SET.finditer(command) if "${" in command else ():
        first.setdefault(m[1] or m[2], m.end())

    def same(m: re.Match[str]) -> str:
        if m[2] and first.get(m[1], len(command)) > m.start():
            return m[0]
        names.add(m[1])
        return f"${{{m[1]}}}"

    written = _SAME_VALUE.sub(same, command) if "${" in command else command
    return (written, frozenset(names)) if names or _ELEMENT.search(command) or _INDEXES.search(command) else None


def filled_in(command: str) -> tuple[str, bool]:
    """(the line with what it hands on filled in, whether it is too long to write out). Nothing when there is nothing to fill in,
    or the line cannot be read."""
    if not _WORTH_READING.search(command) and (RESPELLED.get() is None or not _ELEMENT.search(command)):
        return "", False
    try:
        filled = _filled(command)
        if filled is None:
            return "", True
        if filled in (command, _without_functions(command)):
            return "", False
        _spend(len(filled), of=1)
    except _Unread:
        return "", False
    except (_TooLong, _Spent):
        return "", True
    return filled, False
