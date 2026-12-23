"""The variables of a command line whose whole value the line itself spells: ``OUT=build; DEST=$OUT/web``.

``spelled_values`` names what is known, never what is not. A variable is in its answer when it is set once, before anything that
could skip or repeat the assignment, to plain characters and to variables that are known the same way. A loop, a condition, a
function, a group, a substitution, a here-document or a job in the background ends the reading there; a file that is sourced, text
that is evaluated, or a changed ``IFS`` makes the answer empty, since any of them may set or split a value."""
from __future__ import annotations

import re
from collections import Counter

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

    def _set(self, name: str, written: str) -> None:
        value = _value(written, self.known, not self.named["HOME"])
        once = self.named[name] == self.bare[name] == 1 and name not in self.attached
        if value and once and len(self.known) < _MOST and not _OF_THE_SHELL.fullmatch(name):
            self.known[name] = value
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
            self.held, self.certain = [], True
        self.before = op
        return True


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
                break
    reading.command(words if at == len(command) else [], "", at)   # a command that is not read to its end says nothing
    return {name: value for name, value in reading.known.items() if name in reading.made}
