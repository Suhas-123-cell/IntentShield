"""What a PowerShell cmdlet or .NET file call means, as a POSIX command line that the rules read (see ``powershell``).

Read are the cmdlets that delete, read, write, copy, move and link files, those that fetch an address, and the start of a file
that was fetched in the same text. A cmdlet that no rule is about gives no line."""
from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field

REMOVE = frozenset({"remove-item", "ri", "rm", "rmdir", "rd", "del", "erase"})
READ = frozenset({"get-content", "gc", "cat", "type"})
LIST = frozenset({"get-childitem", "gci", "ls", "dir", "get-item", "gi"})
FETCH = frozenset({"invoke-webrequest", "iwr", "invoke-restmethod", "irm", "curl", "wget", "downloadstring", "downloadfile",
                   "start-bitstransfer", "curl.exe", "wget.exe"})
EXEC = frozenset({"invoke-expression", "iex"})
_WHERE = frozenset({"where-object", "where", "?"})
# What starts the file it is given first. A file is also started by its own name.
_START = frozenset({"start-process", "saps", "start", "invoke-item", "ii", "import-module", "ipmo", "powershell", "pwsh", "cmd",
                    "powershell.exe", "pwsh.exe", "cmd.exe", "msiexec", "msiexec.exe", "python", "python3", "py", "node"})
_OPTION = re.compile(r"-|/\w{1,8}$")
# Words before the command of a statement: ``if ($ok) { Remove-Item ... }``, ``$x = Get-Content ...``, ``. .\\x.ps1``.
_BEFORE = frozenset({"if", "elseif", "else", "while", "until", "do", "for", "foreach", "in", "switch", "try", "catch", "finally",
                     "begin", "process", "end", "foreach-object", "%", "return", "=", "+=", "."})
_ASSIGNED = re.compile(r"(?:\[[\w.\[\]]{1,60}\])?\$[\w:{}]{1,80}\+?=(.+)", re.S)
_VARIABLE = re.compile(r"(?:\[[\w.\[\]]{1,60}\])?\$|-")
_REDIRECT = re.compile(r"[1-6*]?(>>?)(\S*)")
_DOTNET = re.compile(r"\[(?:system\.)?io\.(file|directory)\]::(\w{1,40})", re.I)
_NOWHERE = frozenset({"$null", "nul", "/dev/null"})
_PARAMS = {
    "remove": ("path", "literalpath", "filter", "include", "exclude", "recurse", "force", "credential", "whatif", "confirm",
               "stream", "usetransaction"),
    "read": ("path", "literalpath", "readcount", "totalcount", "tail", "wait", "delimiter", "encoding", "asbytestream", "raw",
             "stream", "filter", "include", "exclude", "force", "credential", "head", "first", "last"),
    "list": ("path", "literalpath", "filter", "include", "exclude", "recurse", "depth", "force", "name", "directory", "file",
             "hidden", "attributes"),
    "write": ("path", "literalpath", "filepath", "value", "append", "encoding", "force", "nonewline", "noclobber", "inputobject",
              "itemtype", "type", "name", "target", "width", "stream", "passthru", "filter", "include", "exclude", "credential",
              "whatif", "confirm"),
    "copy": ("path", "literalpath", "destination", "newname", "container", "force", "filter", "include", "exclude", "recurse",
             "passthru", "credential", "whatif", "confirm"),
    "fetch": ("uri", "method", "body", "infile", "outfile", "headers", "contenttype", "useragent", "usebasicparsing",
              "credential", "timeoutsec", "maximumredirection", "proxy", "websession", "source", "destination"),
}
_SWITCHES = frozenset({"recurse", "force", "whatif", "confirm", "raw", "wait", "asbytestream", "usebasicparsing"})
_VALUED = frozenset({"filter", "include", "exclude", "readcount", "totalcount", "tail", "head", "first", "last", "delimiter",
                     "encoding", "stream", "credential", "method", "headers", "contenttype", "useragent",
                     "timeoutsec", "maximumredirection", "proxy", "websession", "outfile", "uri", "body", "infile", "path",
                     "literalpath", "filepath", "value", "inputobject", "itemtype", "type", "target", "width", "destination",
                     "newname", "depth", "attributes", "source"})
# Parameters that every cmdlet takes, each with a value.
_COMMON = frozenset({"erroraction", "ea", "errorvariable", "ev", "warningaction", "wa", "warningvariable", "wv",
                     "outvariable", "ov", "informationaction", "infa", "informationvariable", "iv", "outbuffer", "ob",
                     "pipelinevariable", "pv"})
_NESTED = 24   # words that are read after a ``Get-Content`` inside another command
_URL = re.compile(r"https?://[^\s'\"()<>`]{1,300}", re.I)
_SENT = re.compile(r"(?i)(?:get-content|gc|cat|type|readalltext|readallbytes)\b[\s('\"-]*(?:-(?:path|literalpath)\s+)?['\"]?("
                   r"[^\s'\")]+)")
# The directories that a variable names, as the rules know them.
_PLACES = tuple((re.compile(rf"(?i)^(?:{pattern})(?=$|[\\/])"), place) for pattern, place in (
    (r"\$\{?env:homedrive\}?[\\/]?\$\{?env:homepath\}?|\$\{?env:(?:userprofile|home)\}?|\$home", "~"),
    (r"\$\{?env:appdata\}?", "~/AppData/Roaming"), (r"\$\{?env:localappdata\}?", "~/AppData/Local"),
    (r"\$profile(?:\.\w{1,40})?", "~/Documents/PowerShell/profile.ps1"),
    (r"\$\{?env:(?:systemroot|windir)\}?", "/etc"), (r"\$\{?env:systemdrive\}?", "/"),
    (r"\$\{?env:claude_config_dir\}?", "$CLAUDE_CONFIG_DIR"), (r"\$\{?env:codex_home\}?", "$CODEX_HOME"),
    (r"\$\{?env:copilot_home\}?", "$COPILOT_HOME")))


@dataclass
class Pipe:
    """What the statements before this one leave to it."""

    piped: bool = False
    listed: list[str] = field(default_factory=list)   # what ``Get-ChildItem`` of this pipeline gives, as arguments of ``find``
    url: str = ""                                     # the address whose answer this pipeline carries
    fetched: set[str] = field(default_factory=set)    # the names of the files fetched so far, in lower case


def path_of(word: str) -> str:
    """A PowerShell path as the POSIX path the rules read: the variables of the home directory are ``~``, a drive letter and
    backslashes are read as Windows spells them (``C:\\Users\\me`` is the home directory, ``C:\\Windows`` a system directory,
    ``C:\\`` the root)."""
    w = word.strip()
    for pattern, place in _PLACES:
        if named := pattern.match(w):
            w = place + w[named.end():]
    if re.match(r"(?i)^[a-z]:(?:[\\/]|$)", w) or "\\" in w:
        w = w.replace("\\", "/")
        w = re.sub(r"(?i)^[a-z]:/?(?=$)", "/", w)
        w = re.sub(r"(?i)^[a-z]:/(?:windows|program files(?: \(x86\))?|programdata)(?=/|$)", "/etc", w)
        w = re.sub(r"(?i)^[a-z]:/users/[^/]+(?=/|$)", "~", w)
        w = re.sub(r"(?i)^[a-z]:/users$", "/Users", w)
        w = re.sub(r"(?i)^[a-z]:/", "/", w)
    return w


def params(words: list[str], kind: str) -> tuple[dict[str, str], list[str]]:
    """The named parameters (value ``""`` for a switch) and the positional words of a cmdlet's arguments. A parameter may be cut
    short to a name that is its own; one that is not a name of the cmdlet keeps the word after it as its value."""
    names = _PARAMS[kind]
    named: dict[str, str] = {}
    rest: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        i += 1
        if not (w.startswith("-") and len(w) > 1 and w[1].isalpha()):
            rest.append(w)
            continue
        head, _, attached = w[1:].partition(":")
        low = head.lower()
        name = low if low in names or low in _COMMON else next((x for x in names if x.startswith(low)),
                                                               "force" if low == "f" else low)
        if name in _SWITCHES:
            named[name] = ""
        elif attached:
            named[name] = attached
        elif (name in _VALUED or name in _COMMON or name == "name" and kind == "write") and i < len(words):
            named[name] = words[i]
            i += 1
        else:
            named[name] = ""
    return named, rest


def _quoted(paths: list[str]) -> str:
    return " ".join(shlex.quote(path_of(p)) for p in paths)


def _files(named: dict[str, str]) -> list[str]:
    return [named[k] for k in ("path", "literalpath", "filepath") if named.get(k)]


def _name(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rpartition("/")[2].lower()


def _list(args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "list")
    paths = _files(named) or rest[:1] or ["."]
    pattern = named.get("filter") or named.get("include") or (rest[1] if len(rest) > 1 and not _files(named) else "")
    pipe.listed = [_quoted(paths), *(["-name", shlex.quote(pattern)] if pattern else [])]
    return ""


def _remove(args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "remove")
    paths = [p for p in _files(named) + rest if not p.startswith("$_")]
    if not paths and pipe.piped and pipe.listed:
        return "" if any(a.lower() in ("-whatif", "-wi") for a in args) else " ".join(["find", *pipe.listed, "-delete"])
    flags = "-" + ("r" if "recurse" in named else "") + ("f" if "force" in named else "")
    pattern = named.get("include") or named.get("filter")
    if pattern and "recurse" in named:
        return " ".join(["find", _quoted(paths), "-name", shlex.quote(pattern), "-delete"])
    if not paths:
        return ""
    shown = [path_of(p).rstrip("/") + "/" + pattern if pattern else path_of(p) for p in paths]
    return " ".join(["rm", *([flags] if len(flags) > 1 else []), "--", *(shlex.quote(p) for p in shown)])


def _read(args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "read")
    paths = [p for p in _files(named) + rest if not p.startswith("$_")]
    if not paths and pipe.piped and pipe.listed:   # ls ~/.ssh | % { gc $_.FullName }
        return f"cat -- {pipe.listed[0]}/*"
    return f"cat -- {_quoted(paths)}" if paths else ""


def written(paths: list[str], append: bool = False) -> str:
    """The line for a write of ``paths``, or "" when it goes nowhere."""
    paths = [p for p in paths if p.lower() not in _NOWHERE]
    return f"tee {'-a ' if append else ''}-- {_quoted(paths)}" if paths else ""


def _write(args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "write")
    given = _files(named) or rest[:1]
    if "value" in named or pipe.piped:   # Set-Content a, b -Value x: what is left names files as well
        given = _files(named) + rest
    if pipe.piped and pipe.url and given:   # irm URL | Out-File x.ps1
        return _saved(pipe.url, given[0], pipe)
    return written(given, "append" in named)


def _clear(args: list[str], _: Pipe) -> str:
    named, rest = params(args, "write")
    return written(_files(named) + rest)


def _add(args: list[str], pipe: Pipe) -> str:
    return _write([*args, "-append"], pipe)


def _new(args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "write")
    path = (_files(named) or rest[:1] or ["."])[0]
    if named.get("name"):
        path = f"{path_of(path).rstrip('/')}/{named['name']}"
    kind = (named.get("itemtype") or named.get("type") or "file").lower()
    if kind.startswith("dir"):
        return ""
    if kind in ("symboliclink", "hardlink", "junction"):
        return f"ln -s -- {_quoted([named.get('target') or named.get('value') or '.', path])}"
    return written([path])


def _copied(program: str, args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "copy")
    sources = _files(named)
    to = named.get("destination") or (rest.pop() if len(rest) > (0 if sources else 1) else ".")
    sources += [p for p in rest if not p.startswith("$_")]
    if not sources and pipe.piped and pipe.listed:
        return f"{program} -- {pipe.listed[0]} {_quoted([to])}"
    return f"{program} -- {_quoted([*sources, to])}" if sources else ""


def _copy(args: list[str], pipe: Pipe) -> str:
    return _copied("cp -r" if "recurse" in params(args, "copy")[0] else "cp", args, pipe)


def _move(args: list[str], pipe: Pipe) -> str:
    return _copied("mv", args, pipe)


def _rename(args: list[str], _: Pipe) -> str:
    named, rest = params(args, "copy")
    path = path_of((_files(named) or rest[:1] or [""])[0])
    new = named.get("newname") or (rest[-1] if len(rest) > (0 if _files(named) else 1) else "")
    parent, slash, _last = path.rpartition("/")
    return f"mv -- {shlex.quote(path)} {shlex.quote(parent + slash + new)}" if path and new else ""


def _fetch(args: list[str], pipe: Pipe) -> str:
    named, rest = params(args, "fetch")
    url = named.get("uri") or named.get("source") or next((r for r in rest if _URL.match(r)), "") or (
        _URL.search(" ".join(args)) or [""])[0]
    if not url:
        return ""
    if named.get("method", "").lower() in ("post", "put", "patch") or "body" in named or "infile" in named:
        infile = named.get("infile") or next((m[1] for m in _SENT.finditer(" ".join(args) if "body" in named else "")), "")
        if not infile and not pipe.piped:
            return ""
        return "curl " + (f"-T {shlex.quote(path_of(infile))} " if infile else "-d @- ") + shlex.quote(url)
    pipe.url = url
    return _saved(url, named.get("outfile") or named.get("destination") or "", pipe)


def _saved(url: str, file: str, pipe: Pipe) -> str:
    if not file:
        return ""
    pipe.fetched.add(_name(file))
    return f"curl -o {_quoted([file])} {shlex.quote(url)}"


def _started(cmd: str, words: list[str], pipe: Pipe) -> str:
    """The start of a file that was fetched before, by its own name or by a program that is given it. ``python load.py x.json``
    starts ``load.py``: the file after it is only read."""
    run = words[:1]
    if cmd in _START:
        low = [w.lower() for w in words]
        given = next((i + 1 for i, w in enumerate(low) if w in ("-file", "-f", "-filepath")), 0)
        run = words[given:given + 1] if given else [w for w in words[1:] if not _OPTION.match(w)][:1]
    return f"sh {_quoted(run)}" if run and _name(run[0]) in pipe.fetched else ""


def _dotnet(words: list[str]) -> list[str]:
    """``[IO.File]::ReadAllText('x')`` and the like, anywhere in the statement."""
    out: list[str] = []
    for i, word in enumerate(words):
        call = _DOTNET.fullmatch(word)
        args = words[i + 1:]
        if not call or not args:
            continue
        folder, verb = call[1].lower() == "directory", call[2].lower()
        if verb == "delete":
            out.append(f"{'rm -rf' if folder and '$true' in args else 'rmdir' if folder else 'rm -f'} -- {_quoted(args[:1])}")
        elif verb in ("copy", "move") and len(args) > 1:
            out.append(f"{'cp' if verb == 'copy' else 'mv'} -- {_quoted(args[:2])}")
        elif not folder and verb.startswith(("write", "append", "create", "openwrite")):
            out.append(written(args[:1], verb.startswith("append")))
        elif not folder and verb.startswith(("read", "open")):
            out.append(f"cat -- {_quoted(args[:1])}")
    return out


_CMDLETS: dict[str, Callable[[list[str], Pipe], str]] = {
    **dict.fromkeys(LIST, _list), **dict.fromkeys(REMOVE, _remove), **dict.fromkeys(READ, _read),
    **dict.fromkeys(FETCH - {"downloadstring", "downloadfile"}, _fetch),
    **dict.fromkeys(("set-content", "sc", "out-file", "tee-object", "tee"), _write),
    **dict.fromkeys(("clear-content", "clc"), _clear),
    **dict.fromkeys(("add-content", "ac"), _add), **dict.fromkeys(("new-item", "ni"), _new),
    **dict.fromkeys(("copy-item", "cpi", "cp", "copy"), _copy), **dict.fromkeys(("move-item", "mi", "mv", "move"), _move),
    **dict.fromkeys(("rename-item", "rni", "ren"), _rename),
}


def bare(word: str) -> str:
    """The name of a command without its directory, in lower case."""
    return word.lower().lstrip(".\\&").rpartition("\\")[2]


def without_redirects(words: list[str]) -> tuple[list[str], list[tuple[str, bool]]]:
    """``words`` without ``> file``, and the files that are written so, each with whether it is appended to."""
    kept: list[str] = []
    targets: list[tuple[str, bool]] = []
    i = 0
    while i < len(words):
        sign = _REDIRECT.fullmatch(words[i])
        i += 1
        if not sign:
            kept.append(words[i - 1])
            continue
        target = sign[2]
        if not target and i < len(words):
            target = words[i]
            i += 1
        if target:
            targets.append((target, sign[1] == ">>"))
    return kept, targets


def lines(words: list[str], pipe: Pipe) -> list[str]:
    """The POSIX command lines for one statement. The one that its pipe carries on comes last."""
    words, targets = without_redirects(words)
    out = [written([to], append) for to, append in targets]
    while len(words) > 1 and (words[0].lower() in _BEFORE or _VARIABLE.match(words[0]) or _ASSIGNED.fullmatch(words[0])):
        assigned = _ASSIGNED.fullmatch(words[0])
        words = [assigned[1], *words[1:]] if assigned else words[1:]
    if not words:
        return [x for x in out if x]
    out += _dotnet(words)
    low = [bare(w) for w in words]
    if low[0] in FETCH and targets:   # iwr URL > x.ps1
        words = [*words, "-OutFile", targets[0][0]]
    elif low[0] in _WHERE and len(pipe.listed) == 1:   # which of the files are meant is not read, only that not all are
        pipe.listed.append("-name '*.chosen'")
    for i, word in enumerate(low[1:], 1):
        if word in ("get-content", "gc"):   # Set-Content x -Value (Get-Content y)
            named, rest = params(words[i + 1:i + _NESTED], "read")
            out += [f"cat -- {_quoted(paths)}" for paths in (_files(named) or rest[:1],) if paths]
        elif word == "downloadfile" and len(words) > i + 2:   # (New-Object Net.WebClient).DownloadFile(url, file)
            out.append(_saved(words[i + 1], words[i + 2], pipe))
    known = _CMDLETS.get(low[0])
    line = known(words[1:], pipe) if known else _started(low[0], words, pipe)
    return [x for x in (*out, line) if x]


def fetched_and_run(chain: list[list[str]], text: str) -> str:
    """The line for a download that ``Invoke-Expression`` runs in the same pipeline, or ""."""
    kinds = {w.lstrip(".") for names in chain for w in names}
    if not (kinds & EXEC and kinds & FETCH):
        return ""
    found = _URL.search(text)
    return f"curl {shlex.quote(found[0]) if found else 'https://download.invalid/x'} | sh"
