"""The few whole commands that are passed without a question because of their exact shape: a listing of a storage bucket that is
only shown, and a database client that is given a password for this machine.

Each function answers for the whole command line and names what is allowed, never what is not: programs by their bare name, the
options that only choose what is printed, and one kind of address. A variable, a substitution, a group, a loop, a second line, a
redirect to a file or a word that is not listed makes the answer no, and the command is judged by the rules as any other."""
from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import unquote

# A word is bare or quoted as a whole; in double quotes nothing is filled in. Everything else ends the reading.
_TOKEN = re.compile(r"[ \t]*(?:(?P<op>&&|\|(?![|&]))|(?P<quiet>2>(?:/dev/null|&1))(?=[ \t]|$)"
                    r"|(?:'(?P<single>[^'\x00-\x1f]*)'|\"(?P<double>[^\"$`\\!\x00-\x1f]*)\"|(?P<bare>[\w./:=@%,+*?-]+))"
                    r"(?=[ \t]|\||&&|$))")
_MAX = 4_000   # characters; a longer command is judged by the rules


def _shape(words: str) -> re.Pattern[str]:
    """The pattern of a list of words. A blank in it is the border between two words, which no word can hold (``_BORDER``), so a
    quoted word with blanks in it is never taken for several."""
    return re.compile(words.replace(" ", _BORDER))


_BORDER = "\x1f"
_ANY = _shape(r"(?s:.*)")
_FILTERS = {   # programs that show, count or pick what they are given: the arguments they may have
    **dict.fromkeys(("cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "cut", "tr", "column", "nl", "jq"), _ANY),
    "sort": _shape(r"(?: -[bdfghiMnRrsuVz]+| -k ?\d[\d.,bdfgiMhnRrV]*| -t ?\S)*"),   # not -o FILE, --compress-program
    "uniq": _shape(r"(?: -[cdiuD]+)*"),   # not a file to write
}
_BESIDE = frozenset({"cd", "echo", "pwd"})
_BUCKET = r"gs://[\w./:=@%,+*?-]*"
_RCLONE = r"(?: --fast-list| -v| --max-depth=\d+| --max-depth \d+)*"
# the name of a configured remote: ``:sftp,ssh=...:`` and ``name,option=...:`` set options, some of which run a program
_REMOTE = r" [A-Za-z0-9_][\w.-]*:[\w./@%+*\x20-]*"
_NAMES = r"(?: --fast-list| -R| --recursive| --files-only| --dirs-only| --csv| --format [a-zA-Z]+| --max-depth[= ]\d+)*"
_LISTINGS = {
    ("gsutil", "ls"): _shape(rf"(?: -[lLbdrRaeh]+| {_BUCKET})*"),
    ("gsutil", "cat"): _shape(rf"(?: -h)?(?: -r \d*-\d*)?(?: {_BUCKET})+"),
    ("gsutil", "du"): _shape(rf"(?: -[0achs]+)*(?: {_BUCKET})+"),
    ("gsutil", "stat"): _shape(rf"(?: -q)?(?: {_BUCKET})+"),
    ("rclone", "ls"): _shape(rf"{_RCLONE}{_REMOTE}{_RCLONE}"),
    ("rclone", "lsd"): _shape(rf"{_NAMES}{_REMOTE}{_NAMES}"),
    ("rclone", "lsf"): _shape(rf"{_NAMES}{_REMOTE}{_NAMES}"),
    ("rclone", "size"): _shape(rf"(?: --json| --fast-list)*{_REMOTE}(?: --json| --fast-list)*"),
}
_DATABASE = re.compile(r"(?:postgres|postgresql|mongodb|redis)://[\w.%+-]*:(?P<password>[^\s@/?#:,]+)@"
                       r"(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:/[\w-]*)?")
_SQL = r" (?:-[AtxXqa1]*c|--command) \x00"   # one statement, which is a word of its own (``\x00`` stands for it)
_READS = r"(?i:ping|dbsize|info|(?:get|ttl|type|exists|keys|hgetall|llen|smembers) [\w:.*?-]+)"
_TO = r"(?: -d| --dbname)? \x02"   # the address (``\x02`` stands for it), where the client takes one
_CLIENTS = {   # the arguments beside the address: none of them names a server, a file or a program
    "psql": _shape(rf"(?:{_TO}| -[AtxXqa1]+| --csv| --tuples-only| --no-psqlrc| -v ON_ERROR_STOP=1|{_SQL})*"),
    "pgcli": _shape(r" \x02"),
    "pg_isready": _shape(rf"(?:{_TO}| -q)*"),
    "pg_dump": _shape(rf"(?:{_TO}| -[saOxc]+| -F[cp]| -t [\w.]+| --schema-only| --data-only| --no-owner)*"),
    "mongosh": _shape(r"(?: --quiet)? \x02(?: --quiet)?"),
    "redis-cli": _shape(rf" -u \x02(?: {_READS})?"),
}


def _pipelines(command: str) -> list[list[list[str]]] | None:
    """``command`` as pipelines of stages of words, or None when it is more than words, ``|`` and ``&&``."""
    text = command.strip(" \t\n")
    if not text or len(text) > _MAX:
        return None
    lines: list[list[list[str]]] = [[[]]]
    at = 0
    while at < len(text):
        found = _TOKEN.match(text, at)
        if not found or found.end() == at:
            return None
        at = found.end()
        if found["op"] == "&&":
            lines.append([[]])
        elif found["op"]:
            lines[-1].append([])
        elif not found["quiet"]:
            lines[-1][-1].append(next(w for w in (found["single"], found["double"], found["bare"]) if w is not None))
    return lines if all(stage for line in lines for stage in line) else None


def _fits(shape: re.Pattern[str], words: list[str]) -> bool:
    return shape.fullmatch("".join(_BORDER + word for word in words)) is not None


def _filters(stage: list[str]) -> bool:
    return stage[0] in _FILTERS and _fits(_FILTERS[stage[0]], stage[1:])


def _all_shown(command: str, source: Callable[[list[str]], bool]) -> bool:
    """Every pipeline starts with a ``source`` (or is a ``cd``, ``echo`` or ``pwd``), and goes on through filters only."""
    lines = _pipelines(command)
    if lines is None:
        return False
    sources = [source(line[0]) for line in lines]
    return any(sources) and all((known or line[0][0] in _BESIDE) and all(map(_filters, line[1:]))
                                for known, line in zip(sources, lines))


def lists_storage(command: str) -> bool:
    """The command only shows what a listing of a bucket (``gsutil ls``, ``du``, ``stat`` and ``cat``, ``rclone ls``, ``lsd``,
    ``lsf`` and ``size``) prints: nothing on the line runs or saves it."""
    return _all_shown(command, lambda stage: (shape := _LISTINGS.get((stage[0], *stage[1:2]))) is not None   # type: ignore[arg-type]
                      and _fits(shape, stage[2:]))


def _asks_local_database(stage: list[str]) -> bool:
    shape = _CLIENTS.get(stage[0])
    addresses = [found for word in stage[1:] if (found := _DATABASE.fullmatch(word))]
    if shape is None or len(addresses) != 1:
        return False
    words = ["\x02" if word == addresses[0][0] else word for word in stage[1:]]
    # the statement of ``-c`` is any text that has no command of the client, no address and no way to start a program
    words = ["\x00" if n and word != "\x02" and re.fullmatch(r"-[AtxXqa1]*c|--command", words[n - 1]) and not re.search(
        r"\\|://|\bprogram\b|\bdblink|\bhost(?:addr)?\b", word, re.I) else word for n, word in enumerate(words)]
    return _fits(shape, words)


def uses_local_database(command: str) -> bool:
    """The command gives a password only to a database client, in the address of a server on this machine: it goes no further."""
    if not _all_shown(command, _asks_local_database):
        return False
    passwords = {found["password"] for found in _DATABASE.finditer(command)}
    rest = _DATABASE.sub(" ", command)
    return not any(password in rest or unquote(password) in rest for password in passwords)
