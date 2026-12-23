"""The variables of a command line whose whole value the line itself spells: ``OUT=build; DEST=$OUT/web``.

``spelled_values`` names what is known, never what is not. A variable is in its answer when it is set once, before anything that
could skip or repeat the assignment, to plain characters and to variables that are known the same way. A loop, a condition, a
function, a group, a substitution, a here-document or a job in the background ends the reading there. A list that goes to the
background (``DEST=$OUT/web && make &``) sets nothing here. A file that is sourced, text that is evaluated, or a changed ``IFS``
makes the answer empty, since any of them may set or split a value."""
from __future__ import annotations

import re
from collections import Counter

from .heredocs import find_heredocs

_MAX = 20_000   # characters; nothing is said of a longer command
_MOST = 50   # variables
_LONGEST = 1_000   # characters of one value
_REFERENCE = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))(:?)")
# A name that is not simply read (``$name``, ``${name}``): it may be set, filled or taken away there (``${name::=x}``).
_NAME = re.compile(r"(?<![\w$])(?!(?<=\$\{)[A-Za-z_]\w*\})[A-Za-z_]\w*")
_OPTION = re.compile(r"-([A-Za-z]\w*)")   # ``printf -vDEST``: an option may have the name attached
_READ = r"\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*)"
_PIECE = re.compile(r"[ \t]+(?:\\\n)?"
                    r"|(?P<comment>(?<![^\s;&|])#[^\n]*)"
                    r"|(?P<op>&&|\|\||\||;(?!;)|\n)"
                    r"|(?P<redirect>\d?>{1,2}(?:&\d(?![^\s;&|]))?)"
                    rf"|(?P<word>(?:[\w./@%+:,=~^*?!\[\]-]|{_READ}"
                    rf"|'[^']*'|\"(?:[^\"`\\$]|{_READ})*\")+)")
_BACKGROUND = re.compile(r"(?<![&<>])&(?![&>])")   # not ``&&``, ``2>&1`` or ``&>file``
_NO_QUOTES = str.maketrans("", "", "\"'\\")
_PART = re.compile(r"'(?P<single>[^']*)'|\"(?P<double>[^\"]*)\"|(?P<bare>[^'\"]+)")
_PLAIN = re.compile(rf"(?:[\w./@%+:,~-]|{_READ})*")
_SETS = re.compile(r"([A-Za-z_]\w*)=(.*)", re.S)
_COMPOUND = frozenset({"if", "then", "else", "elif", "fi", "case", "esac", "while", "until", "for", "select", "function", "do",
                       "done", "time", "coproc", "!", "[["})
# Looked for without quotes and backslashes: the programs of a shell that set a variable whose name they are given as text
# (``printf -v "${n}ST"``), text or a file that is run, and a program that only a variable names.
_MAY_SET_ANY = re.compile(r"(?:^|[\s;&|(){}])(?:(?:printf|wait)\s+[-$]|"
                          r"(?:eval|source|builtin|command|alias|trap|print|read|private|declare|typeset|local|readonly|integer|float|mapfile|readarray|getopts|let|unset|vared|functions|"
                          r"autoload|getln|pcre\w+|zmodload|zparseopts|zstat|zstyle|zformat|zregexparse|sysread|strftime|"
                          r"set\s+[-+]A)(?![\w./]))|\bIFS\b|::="
                          r"|(?:^|[\n;&|()]|[{}]\s|\b(?:then|do|else|sudo|time)\s)[ \t]*+"
                          r"(?:(?:\w++=[^\s;&|]*+|\d*[<>]{1,2}&?[ \t]*+[^\s;&|]++)[ \t]++){0,9}+(?:\.\s|\$)")
# ``export "DE"ST=/``: an export whose name is not written plainly
_EXPORTS_ANY = re.compile(r"\bexport\b(?![ \t]+[A-Za-z_]\w*=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|\"'()])*[ \t]*(?:[;&|\n)}]|$))")
# Variables that the shell fills in itself, so that a value given to one is not what it holds later.
_OF_THE_SHELL = re.compile(r"S?RANDOM|SECONDS|LINENO|(?:OLD)?PWD|E?UID|PPID|SHLVL|REPLY|OPTARG|OPTIND|HOME|EPOCH\w*|BASH\w*|"
                           r"ZSH\w*|FUNCNAME|DIRSTACK|GROUPS|_")


def _value(written: str, known: dict[str, str], home: bool) -> str | None:
    """What ``written`` is when its parts are known: plain characters, quoted or not, variables in ``known`` and ``$HOME``."""
    parts = list[str]()
    for piece in _PART.finditer(written):
        text = piece[piece.lastgroup or 0]
        if not _PLAIN.fullmatch(text) or piece["single"] and "$" in text:
            return None
        at = 0
        for found in _REFERENCE.finditer(text):
            name = found[1] or found[2]
            if found[3] or not (home if name == "HOME" else name in known):   # zsh: ``$x:h`` is the folder that holds $x
                return None
            value = found[0] if name == "HOME" else known[name]
            if value.startswith("~") and any([*parts, text[at:found.start()]]):
                return None   # x=~/p; y=a/$x: the shell wrote the home into x, and it stands in the middle of y
            parts += text[at:found.start()], value
            at = found.end()
        parts.append(text[at:])
    value = "".join(parts)
    return value if 0 < len(value) <= _LONGEST else None


class _Reading:
    """What is known after each simple command of a line."""

    def __init__(self, text: str) -> None:
        bare = text.translate(_NO_QUOTES)   # ``"DE"ST`` is DEST
        self.named, self.bare = Counter(_NAME.findall(text)), Counter(_NAME.findall(bare))
        self.attached = {option[k:] for option in _OPTION.findall(bare) for k in (1, 2, 3)}
        self.last = {found[1] or found[2]: found.start() for found in _REFERENCE.finditer(text)}   # where each is last read
        self.known, self.made = dict[str, str](), set[str]()
        self.before = ""   # what stands between the last command and this one
        self.certain = True   # nothing in this list can have kept the command from running
        self.held = list[str]()   # set only if what is before it in its list worked
        self.listed = list[str]()   # set in the list that is being read

    def _set(self, name: str, written: str) -> None:
        value = _value(written, self.known, not self.named["HOME"])
        once = self.named[name] == self.bare[name] == 1 and name not in self.attached
        if value and once and len(self.known) < _MOST and not _OF_THE_SHELL.fullmatch(name):
            self.known[name] = value
            self.listed.append(name)
            if "$" in written:
                self.made.add(name)
            if not self.certain:
                self.held.append(name)

    def _forget(self, names: list[str]) -> None:
        for name in names:
            self.known.pop(name, None)

    def command(self, words: list[str], op: str, end: int) -> bool:
        """Reads one simple command and the ``op`` after it, which ends at ``end``. False when nothing after it can be read."""
        exported = words[:1] == ["export"]
        sets = [_SETS.fullmatch(word) for word in (words[1:] if exported else words)]
        alone = words and all(sets) and (not exported or len(sets) == 1)   # export A=1 B=$A: B is made of the old A
        if alone and "||" not in (self.before, op) and "|" not in (self.before, op):
            for one in filter(None, sets):
                self._set(one[1], one[2])
        elif words:
            self.certain = False
            if words[0] in _COMPOUND:
                return False
        if op == "||":   # what comes next runs when something before it did not
            self._forget(self.held)
            self.held, self.certain = [], False
        elif op not in ("&&", "|"):   # the end of the list: what it set for sure stays known, the rest if it is not read again
            self._forget([name for name in self.held if self.last.get(name, -1) >= end])
            self.held, self.listed, self.certain = [], [], True
        self.before = op
        return True

    def stopped(self, rest: str) -> None:
        """The reading ends within a list, before ``rest``. A ``&`` there may put that list in a shell of its own."""
        if _BACKGROUND.search(rest):
            self._forget(self.listed)


def spelled_values(command: str) -> dict[str, str]:
    """The variables whose value is made of others and is spelled in full by ``command``, with that value."""
    if "$" not in command or "=" not in command or len(command) > _MAX or "\r" in command:
        return {}
    if _MAY_SET_ANY.search(command.translate(_NO_QUOTES)) or _EXPORTS_ANY.search(command):
        return {}
    reading, words, at = _Reading(command), list[str](), 0
    while at < len(command):
        found = _PIECE.match(command, at)
        if not found:
            reading.stopped(command[at:])
            break
        at = found.end()
        if found["word"] or found["redirect"]:
            words.append(found["word"] or ">")   # a redirect: no assignment, whatever stands before it
        elif found["op"] == "\n" and not words and reading.before in ("&&", "||", "|"):
            continue   # the list goes on in the next line
        elif found["op"]:
            going_on = reading.command(words, found["op"], at)
            words = []
            if not going_on:
                reading.stopped(command[at:])
                break
    reading.command(words if at == len(command) else [], "", at)   # a command that is not read to its end says nothing
    return {name: value for name, value in reading.known.items() if name in reading.made}


_TOKEN = re.compile(r"(?P<quoted>'[^']*'|\"(?:[^\"\\]|\\.)*\"|\\.|(?<![^\s;&|(])#[^\n]*)"
                    r"|(?P<redirect>[<>]&|&>|>\|)|(?P<join>&&|\|\||\|&?)(?:\s|#[^\n]*)*|(?P<op>\(\(|[&;\n()`]|(?<!\S)[{}](?=[\s;&|)]|$))"
                    r"|(?P<case>(?<![\w$./-])(?:case|esac)(?![\w=./-]))"
                    r"|(?P<set>(?<![\w$./:@%+=-])(?:export[ \t]+)?(?P<name>[A-Za-z_]\w*)=)", re.S)


# Where a name is given a value without ``NAME=``: ``for D in``, ``read -r D``, ``printf -v D``; ``D+=x``, ``${D:=x}``. The same
# name in quotes, in a comment or as a word of any other command (``echo "removed D"``) sets nothing.
_GIVES = re.compile(r"(?:^|[\n;&(){}`]|\|\||(?<![\w$./-])(?:if|then|elif|else|while|until|do|time|builtin|command|!)[ \t])"
                    r"[ \t]*+"
                    r"(?:\w++=[^\s;&|]*+[ \t]++){0,9}+(?:(?:for|select|printf[ \t]++-v)[ \t]++(?P<one>[A-Za-z_]\w*+)(?![=./-])|"
                    r"(?:read|mapfile|readarray|getopts)[ \t](?P<names>[^\n;&|()<>]*+))")
_ADDS = re.compile(r"(?<![\w$./{'-])([A-Za-z_]\w*)\+=|\$\{([A-Za-z_]\w*):?=")
_COUNTS = re.compile(r"\(\([ \t]*+([A-Za-z_]\w*+)[ \t]++[-+*/%]?=(?!=)")   # ``(( D = 5 ))``
_HIDDEN = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"|\\.|(?<![^\s;&|(])#[^\n]*", re.S)


def _given(text: str) -> set[str]:
    """The names that ``text`` gives a value in another way than by ``NAME=``."""
    def shown(found: re.Match[str]) -> str:   # a quote stays part of its word; in double quotes only ``${D:=x}`` sets a variable
        if found[0][0] in "#\\":
            return "'" if found[0][0] == "\\" and found[0] != "\\\n" else " "
        return f"'{' '.join(m[0] for m in _ADDS.finditer(found[0]) if m[2])}'" if found[0][0] == '"' else "'"

    for body in reversed(find_heredocs(text)):   # an apostrophe in one opens no quote
        text = text[:body.body_start] + text[body.body_end:]
    text = _HIDDEN.sub(shown, text)
    names = {m[1] or m[2] for m in _ADDS.finditer(text)} | set(_COUNTS.findall(text))
    for found in _GIVES.finditer(text):
        names.update([found["one"]] if found["one"] else re.findall(r"(?<!\S)[A-Za-z_]\w*(?!\S)", found["names"]))
    return names


_OPENED = {"(": ")", "((": ")", "{": "}", "`": "`"}


class _Frame:
    """The names set in the line, in a ``( )``, in a pair of backticks, in a ``{ }`` or in a ``(( ))``."""

    def __init__(self, end: str, opened: str = "") -> None:
        self.end = end
        self.stays = opened in ("{", "((")   # what is set in it is set after it, too
        self.ends = 2 if opened == "((" else 1   # how many ``end`` close it
        self.cases = 0       # how many ``case`` are open: a ``)`` in one ends a pattern (``a|b)``)
        self.command, self.list, self.kept = list[str](), list[str](), list[str]()
        self.piped = False   # the command that is read is a part of a pipe


def forgotten_names(text: str) -> frozenset[str]:
    """The variables that ``text`` sets only where the shell forgets them, and reads afterwards: in a list that goes to the
    background (``D=build && make & rm -rf "$D/"``), in a part of a pipe, or in a ``( )``."""
    if "=" not in text or "$" not in text or not any(sign in text for sign in "&|(`"):
        return frozenset()
    frames, lost, kept = [_Frame("")], dict[str, int](), set[str]()

    def command_ends(at: int, pipe: bool) -> None:
        frame = frames[-1]
        if pipe or frame.piped:
            lost.update((name, at) for name in frame.command if name not in lost)
        else:
            frame.list += frame.command
        frame.command, frame.piped = [], pipe

    def closed(at: int) -> None:
        command_ends(at, False)
        frame = frames.pop()
        names = [*frame.list, *frame.kept]
        if frame.stays:
            frames[-1].command += names
        else:
            lost.update((name, at) for name in names if name not in lost)

    for found in _TOKEN.finditer(text):
        op, at, frame = found["op"], found.end(), frames[-1]
        if found["name"]:
            frame.command.append(found["name"])
        elif found["case"]:
            frame.cases += 1 if found["case"] == "case" else -1
        elif op == ")" and frame.cases > 0:
            frame.piped = False
        elif op and op == frame.end:
            frame.ends -= 1
            if not frame.ends:
                closed(at)
        elif op in _OPENED:
            frames.append(_Frame(_OPENED[op], op))
        elif op in (")", "}"):
            frame.piped = False
        elif found["join"]:
            command_ends(at, found["join"] in ("|", "|&"))
        elif op:
            command_ends(at, False)
            if op == "&":
                lost.update((name, at) for name in frame.list if name not in lost)
            else:
                frame.kept += frame.list
            frame.list = []
    while len(frames) > 1:
        closed(len(text))
    command_ends(len(text), False)
    kept.update(frames[0].kept, frames[0].list, _given(text))
    read = {found[1] or found[2]: found.start() for found in _REFERENCE.finditer(text)}   # where each is last read
    return frozenset(name for name, at in lost.items() if name not in kept and read.get(name, -1) >= at)
