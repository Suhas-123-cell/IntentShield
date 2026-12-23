"""The commands that code given to an interpreter starts, the folders it deletes and the files it opens, as shell text.

``python3 -c "import os; os.system('rm -rf ~')"`` runs ``rm -rf ~``, and so do ``subprocess.run(['rm', '-rf', '/'])``, Perl's and
Ruby's ``system``, Node's ``execSync`` and awk's ``system``; ``open('.env')`` reads what ``cat .env`` does. The code is searched
as text, not parsed: what is found is a command that is written out in the call. A part that the code works out itself stands as
a variable that nothing is known of, and code that puts the whole command together elsewhere is not seen."""
from __future__ import annotations

import bisect
import re
import shlex
from collections.abc import Callable

from .parsing import _INTERPRETERS

# What is read of one piece of code; behind any of these limits the rest is asked about.
MAX_CALLS = 400          # calls that start or delete something
MAX_CALL = 8_000         # characters of one call
MAX_CALL_TEXT = 400_000  # characters of all the calls together, a call inside another counted again
_UNKNOWN = "$not_written_out"   # stands for a part that the code works out itself
_AWKS = frozenset({"awk", "gawk", "mawk", "nawk"})
# awk: ``print | "sh"`` and ``"date" | getline`` run what stands in the string.
_AWK_PIPES = re.compile(r"\|&?\s{0,4}(?=\")|\"((?:[^\"\\\n]|\\.){1,2000})\"\s{0,4}\|&?\s{0,4}getline\b")
_AWK_VALUED = frozenset({"-F", "-v", "-f", "--field-separator", "--assign", "--file", "-i", "--include"})

_CODE_OPTION = re.compile(r"-[A-Za-z]{0,6}[ceErp]|--(?:eval|print|run)\b")
# The calls that start a program. The first group runs text in a shell or takes the words of a command, by its arguments.
_STARTS = re.compile(
    r"(?<![\w$])(?:os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)"
    r"|execSync|execFileSync|execFile|spawnSync|spawn|(?:Kernel\.|IO\.|Open3\.)?(?:system|popen|capture2e?|capture3)"
    r"|shell_exec|passthru|proc_open|exec|Popen|check_call|check_output|run)\s{0,4}(?=[(\"'\[])")
# ``run(`` and ``exec(`` are names of other things too: they count next to the library that makes them start a program.
_LIBRARY = re.compile(r"\bsubprocess\b|child_process")
_BARE = frozenset({"run", "exec", "Popen", "check_call", "check_output", "spawn", "spawnSync", "execFile"})
_RUNS_BY_EXEC = frozenset({"perl", "ruby", "php"})   # there ``exec`` runs a command; in Python and JavaScript, code
_OF_A_LIBRARY = frozenset({"system", "popen"})   # ``prompt.system(...)`` is a method of something else, if ``os`` is nowhere
_ITS_NAME = re.compile(r"\b(?:os|posix|Kernel|Process|IO|Object|self)\b")
_DELETES = re.compile(r"(?<![\w$])(?:shutil\.rmtree|rmtree|remove_tree|FileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry_secure)"
                      r"|(?:fs|fsp|promises|require\(['\"](?:node:)?fs(?:/promises)?['\"]\)(?:\.promises)?)"
                      r"\.(?:rmSync|rmdirSync|rm|rmdir)"
                      r")\s{0,4}(?=[(\"'\[])")
# A file opened to be read. ``Path(...)`` counts when its text is asked for.
_OPENS = re.compile(
    r"(?<![\w$.])(?:(?:io\.|codecs\.)?open|(?:pathlib\.)?Path|file_get_contents|readfile"
    r"|(?:File|IO)\.(?:read|open|binread|readlines|foreach)"
    r"|(?:fs|fsp|promises|require\(['\"](?:node:)?fs(?:/promises)?['\"]\)(?:\.promises)?)\.(?:readFileSync|readFile|createReadStream))"
    r"\s{0,4}(?=[(\"'\[])|(?<![\w$.])(?=(?:pathlib\.)?Path\.home\(\))")
_WRITES = r"['\"][rbt]{0,2}[wax]"
_READS_PATH = re.compile(r"[^;\n]{0,80}?\.(?:read_text|read_bytes|open)\(\s{0,4}"
                         rf"(?!{_WRITES}|[^()\n]{{0,200}}\bmode\s{{0,3}}=\s{{0,3}}{_WRITES})")
_WRITE_MODE = re.compile(rf"\bmode\s{{0,3}}=\s{{0,3}}{_WRITES}")
_HOME = re.compile(r"(?:os\.path\.expanduser\(\s{0,4}(['\"])(?P<path>~[^'\"\n]{0,200})\1\s{0,4}\)|(?:pathlib\.)?Path\.home\(\)"
                   r"|(?:os|require\(['\"](?:node:)?os['\"]\))\.homedir\(\)|Dir\.home|process\.env\.HOME"
                   r"|(?:os\.environ|ENV)\[\s{0,4}['\"]HOME['\"]\s{0,4}\]|os\.getenv\(\s{0,4}['\"]HOME['\"]\s{0,4}\))")
_STRING = re.compile(r"[rRbBfFuU]{0,2}('''|\"\"\"|'|\"|`)")
_FILLED = re.compile(r"\$?\{[^{}\n]{0,200}\}|#\{[^{}\n]{0,200}\}")
_SPACE = re.compile(r"\s{0,200}")
_ESCAPES = {"n": "\n", "t": "\t", "\n": ""}
_ESCAPED = re.compile(r"\\(.)", re.S)
# What stands between two quotes. Each character is taken once (``*+``), so that a quote without an end costs one pass.
_INSIDE = {**{q: re.compile(rf"(?:[^\\{q}]|\\.)*+{q}", re.S) for q in ("'", '"', "`")},
           **{q * 3: re.compile(rf"(?:[^\\{q}]|\\.|{q}(?!{q}{q}))*+{q * 3}", re.S) for q in ("'", '"')}}


def _string(code: str, at: int, endless: set[str]) -> tuple[str, int] | None:
    """The text of the string literal at ``at`` and where it ends. A part that is filled in (``{x}``, ``${x}``) is unknown.
    ``endless``: the quotes that were found to have no end in ``code``; one that comes later has none either."""
    start = _STRING.match(code, at)
    if not start or start[1] in endless:
        return None
    quote, prefix = start[1], code[at:start.start(1)].lower()
    end = _INSIDE[quote].match(code, start.end())
    if not end:
        endless.add(quote)
        return None
    text = end[0][:-len(quote)]
    if "r" not in prefix:
        text = _ESCAPED.sub(lambda m: _ESCAPES.get(m[1], m[1]), text)
    formatted = "f" in prefix or quote == "`" or "#{" in text
    return (_FILLED.sub(_UNKNOWN, text) if formatted else text), end.end()


def _value(code: str, at: int, endless: set[str]) -> tuple[str, int]:
    """The text of one argument at ``at``, up to the ``,``, ``)`` or ``]`` that ends it, and where that stands. A home directory
    that the language looks up is ``~``; anything else that is not a string is unknown."""
    out, depth, k = list[str](), 0, at
    while k < len(code):
        k = _SPACE.match(code, k).end()  # type: ignore[union-attr]   # it matches the empty text too
        if k >= len(code) or depth == 0 and code[k] in ",)]};":
            break
        if depth == 0 and (home := _HOME.match(code, k)):
            out.append(home["path"] or "~")
            k = home.end()
        elif found := _string(code, k, endless):
            if depth == 0:
                out.append(found[0])
            k = found[1]
        elif code[k] in "+.":   # what joins two strings
            k += 1
        elif depth == 0 and code[k] == "/" and out:   # Path.home() / "build"
            out.append("/")
            k += 1
        else:
            depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(code[k], 0)
            if not out or out[-1] != _UNKNOWN:
                out.append(_UNKNOWN)
            k += 1
    return "".join(out), k


_Given = list[str | list[str]]


def _arguments(code: str, at: int) -> tuple[_Given, int]:
    """The arguments of the call whose ``(`` (or first argument, in Perl and Ruby) stands at ``at``, texts and lists of texts,
    and where the reading ended."""
    k, found, endless = at + (code[at:at + 1] == "("), list[str | list[str]](), set[str]()
    while k < len(code) and len(found) < 64:
        k = _SPACE.match(code, k).end()  # type: ignore[union-attr]
        if k >= len(code) or code[k] in ")};":
            break
        if code[k] == "[":
            words, k = list[str](), k + 1
            while k < len(code) and code[k] != "]" and len(words) < 256:
                word, k = _value(code, k, endless)
                words.append(word)
                if k < len(code) and code[k] in ")};":
                    break
                k += code[k:k + 1] == ","
            found.append(words)
            k += 1
        else:
            text, k = _value(code, k, endless)
            found.append(text)
        k = _SPACE.match(code, k).end()  # type: ignore[union-attr]
        if code[k:k + 1] != ",":
            break
        k += 1
    return found, k


def _join(words: list[str]) -> str:
    return " ".join(w if w == _UNKNOWN else shlex.quote(w) if not w.startswith("~") else w for w in words)


def _names_words(call: str) -> bool:
    """The command stands in more arguments than the first: ``spawn('rm', ['-rf', '/'])``, Perl's ``system 'rm', '-rf', '/'``."""
    return call.startswith(("spawn", "execFile", "os.exec", "os.spawn")) or (
        call.endswith(("system", "exec")) and call != "os.system")


def _command(name: str, given: _Given) -> str:
    """The command line that a call starts, from its arguments."""
    if not given:
        return ""
    first, rest = given[0], given[1:]
    if isinstance(first, list):   # subprocess.run(['rm', '-rf', '/'])
        return _join(first)
    if rest and isinstance(rest[0], list) and name.startswith(("spawn", "execFile")):   # spawn('rm', ['-rf', '/'])
        return _join([first, *rest[0]])
    if name.startswith(("os.exec", "os.spawn")):   # os.execvp('rm', ['rm', '-rf', '/']), os.execlp('rm', 'rm', '-rf', '/')
        given = given[1:] if name.startswith("os.spawn") else given
        words = given[1] if len(given) > 1 and isinstance(given[1], list) else [w for w in given[1:] if isinstance(w, str)]
        return _join([w for w in given[:1] if isinstance(w, str)] + words[1:])
    if _names_words(name):   # system('rm', '-rf', '/') in Perl and Ruby
        words = [w for w in rest if isinstance(w, str)]
        return _join([first, *words]) if words and _UNKNOWN not in words else first
    return first


def programs(name: str, argv: list[str], stdin: str = "") -> list[str]:
    """The code that the interpreter ``name`` is given: on its command line, or on its input when it is given no file."""
    if name in _AWKS:
        k = 1
        while k < len(argv) and argv[k].startswith("-") and argv[k] != "--":
            if argv[k] in ("-e", "--source", "-f", "--file"):   # the program is that option's value, or a file
                return argv[k + 1:k + 2] if argv[k] in ("-e", "--source") else []
            k += 2 if argv[k] in _AWK_VALUED else 1
        k += argv[k:k + 1] == ["--"]
        return argv[k:k + 1]
    if name not in _INTERPRETERS:
        return []
    found = [w for k, a in enumerate(argv) if k and (_CODE_OPTION.match(a) or k == 1 and a == "eval") for w in argv[k:k + 2]]
    if not found and stdin and all(a.startswith("-") for a in argv[1:]):
        found = [stdin]
    return found


def _deleted(code: str, call: re.Match[str], given: _Given) -> list[str]:
    """``rm -rf`` of each folder, written out in full, that a call deletes. Node deletes a tree only when it is told to."""
    if not re.search(r"rmtree|remove_|rm_r", call[0]) and not re.match(r"[^;\n]{0,400}?\brecursive\b", code[call.end():]):
        return []
    targets = given[0] if given and isinstance(given[0], list) else given[:1]
    return [f"rm -rf {_join([t])}" for t in targets if isinstance(t, str) and t and _UNKNOWN not in t]


def _opened(code: str, call: re.Match[str], given: _Given, end: int) -> list[str]:
    """The file, written out in full, that a call opens to read it. Its arguments end at ``end``."""
    path, mode = (given + ["", ""])[0], next((g for g in given[1:2] if isinstance(g, str)), "")
    if not isinstance(path, str) or not path or _UNKNOWN in path or re.match(r"[rbt]{0,2}[wax]", mode) or (
            _WRITE_MODE.search(code, call.end(), end)):
        return []
    if (not call[0] or "Path" in call[0]) and not _READS_PATH.match(code[call.end():call.end() + 600]):
        return []
    return [path]


def _awk_pipes(code: str) -> list[str]:
    endless = set[str]()
    return [m[1] or (_string(code, m.end(), endless) or ("", 0))[0] for m in _AWK_PIPES.finditer(code)]


# What begins a comment (the whole of it) or a string (its quote, in the group) in each language. A pattern of JavaScript
# (``/'/g``) is taken whole, since a quote in it begins nothing.
_JS = re.compile(r"""//[^\n]*|/\*.*?(?:\*/|\Z)|(?:[(,=:\[!&|?{;>]|(?<![\w$.])return|\A)\s{0,20}/(?![/*])"""
                 r"""(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,200}+\]){1,400}+/|('|"|`)""", re.S)
_HASH = re.compile(r"""(?<![\w$\\{&])#[^\n]*|('|"|`)""")
_TOKENS = {"python": re.compile(r"""#[^\n]*|(?:(?<!\w)[rRbBuUfFtT]{1,2})?('''|\"\"\"|'|")"""),
           "node": _JS, "deno": _JS, "bun": _JS, "ruby": _HASH, "perl": _HASH, "awk": re.compile(r"""#[^\n]*|(")"""),
           "php": re.compile(r"""(?://|#)[^\n]*|/\*.*?(?:\*/|\Z)|('|"|`)""", re.S)}
# A string with one of these holds code that runs: an f-string, ``${...}``, ``#{...}``, ``@{[...]}``.
_FILLED_IN = {"python": re.compile(r"\A[rRbBuU]{0,2}[fFtT]"), "ruby": re.compile(r"#[{$@]"), "perl": re.compile(r"[@$]\s{0,4}\{"),
              "php": re.compile(r"\{\$|\$\{")}
# What runs a text as code in each language.
_JS_RUNS = re.compile(r"(?<![\w.$])(?:eval|Function)\s{0,4}\(|\bvm\.\w|\bset(?:Timeout|Interval)\(\s{0,4}['\"`]")
_RUNS_STRINGS = {"python": re.compile(r"(?<![\w.])(?:exec|eval|compile)\s{0,4}\("),
                 "node": _JS_RUNS, "deno": _JS_RUNS, "bun": _JS_RUNS,
                 "ruby": re.compile(r"\b(?:instance_|class_|module_)?eval\b"), "perl": re.compile(r"\beval\b(?!\s{0,4}\{)"),
                 "php": re.compile(r"\b(?:eval|assert|create_function)\s{0,4}\(")}
# Patterns with quotes of their own, and texts without quotes (``s/'//``, ``%q(...)``, ``<<~TEXT``, awk's ``/"/``): where a string
# begins cannot be told then.
_ODD_QUOTES = {"perl": re.compile(r"(?<![\w$@%&])(?:s|m|q[qrwx]?|y|tr)\s{0,3}[^\w\s;,=)]|[=!]~|split\s{0,3}\(?\s{0,3}/|<<|^=\w|"
                                  r"\$['\"`]|/[^/\n]{0,200}['\"`#][^/\n]{0,200}/", re.M),
               "ruby": re.compile(r"%[qQwWiIrxs]?[^\w\s=]|[=!]~|<<[~-]?['\"\w]|^=begin|[?$]['\"`#]|"
                                  r"/[^/\n]{0,200}['\"`#][^/\n]{0,200}/", re.M),
               "awk": re.compile(r"/[^/\n]{0,200}[\"#][^/\n]{0,200}/"),
               "php": re.compile(r"\?>|<<<")}


# JavaScript: after one of these words, after a ``)`` and after a sign a ``/`` may begin a pattern and not divide.
_BEFORE_A_PATTERN = frozenset({"", "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do",
                               "else", "await", "yield", "default", "extends"})
_SLASH = re.compile(r"([\w$]{0,40}\]?)\s{0,20}/")


def _language(name: str) -> str:
    return "awk" if name in _AWKS else "python" if name.startswith(("python", "pypy", "ipython")) else name


def _texts(code: str, language: str) -> list[tuple[int, int]]:
    """Where the comments and string literals of ``code`` stand. What is written in one is text and does not run, but for a string
    that is filled in with code. None is given for code that runs text (``exec``, ``eval``), for one whose strings cannot be told
    apart by their quotes, and for a language that is not known here: then every call counts, wherever it is written."""
    token, odd = _TOKENS.get(language), _ODD_QUOTES.get(language)
    if token is None or odd and odd.search(code):
        return []
    spans, filled, k = list[tuple[int, int]](), _FILLED_IN.get(language), 0
    while (start := token.search(code, k)) is not None:
        if token is _JS and any(m[1] in _BEFORE_A_PATTERN for m in _SLASH.finditer(code, k, start.start())):
            return []   # it may be a pattern, with quotes that begin nothing
        k = start.end()
        if start[1] is None:   # a comment, or a pattern of JavaScript, which is not text: ``{} / run() / 2`` looks like one
            if token is not _JS or start[0].startswith(("//", "/*")):
                spans.append(start.span())
            continue
        end = _INSIDE[start[1]].match(code, k)
        if not end or language in ("python", "node") and len(start[1]) == 1 and start[1] != "`" and _BREAKS.search(end[0]):
            return []   # not code that runs as it is read here
        k = end.end()
        said = code[start.start():k]
        if start[1] != "`" and not (filled and filled.search(said)):   # `...` runs, or is filled in
            spans.append((start.start(), k))
        elif (filled or token is _JS) and said.count("{") > said.count("}"):
            return []   # ``"#{x ? "a" : run("b")}"``: the quote is one of the code that fills it in
    inside = _within(spans)
    runs = _RUNS_STRINGS.get(language)
    return [] if runs and any(not inside(m.start()) for m in runs.finditer(code)) else spans


_BREAKS = re.compile(r"(?<!\\)\n")


def _within(spans: list[tuple[int, int]]) -> Callable[[int], bool]:
    """Whether a place stands inside one of ``spans``, which are in order."""
    starts = [a for a, _ in spans]

    def inside(at: int) -> bool:
        k = bisect.bisect_right(starts, at) - 1
        return k >= 0 and spans[k][0] < at < spans[k][1]
    return inside


def commands(name: str, argv: list[str], stdin: str = "") -> tuple[list[str], list[str], bool]:
    """The shell text of each command that the code starts and each folder it deletes; the files it opens to read; and whether
    some of it was not read (see the limits above)."""
    out, opened = list[str](), list[str]()
    calls, read, unread, language = 0, 0, False, _language(name)
    for code in programs(name, argv, stdin):
        library = bool(_LIBRARY.search(code))
        kinds = (_STARTS,) if name in _AWKS else (_STARTS, _DELETES, _OPENS)
        is_text = _within(_texts(code, language))
        for call in sorted((m for kind in kinds for m in kind.finditer(code)), key=lambda m: m.start()):
            called = call[0].strip()
            if is_text(call.start()) or (called in _OF_A_LIBRARY and code[max(call.start() - 1, 0):call.start()] == "."
                                         and not _ITS_NAME.search(code)):
                continue
            if call.re is _STARTS and (called in _BARE and not library and not (called == "exec" and name in _RUNS_BY_EXEC)
                                       or name in _AWKS and called != "system"):
                continue
            calls += call.re is not _OPENS
            if calls > MAX_CALLS or read > MAX_CALL_TEXT:
                return list(dict.fromkeys(out)), list(dict.fromkeys(opened)), True
            window = code[call.start():call.start() + MAX_CALL]
            if not (within := call.re.match(window)):
                continue
            given, end = _arguments(window, within.end())
            read += end
            if call.re is _OPENS:
                opened.extend(_opened(window, within, given, end))
                continue
            found = _deleted(window, within, given) if call.re is _DELETES else [_command(called, given)]
            unread = unread or end >= MAX_CALL and (len(given) < 2 or _names_words(called))
            out.extend(text for text in found if text.strip() and text.strip() != _UNKNOWN)
        if name in _AWKS:
            piped = _awk_pipes(code)
            out.extend(piped[:MAX_CALLS])
            unread = unread or len(piped) > MAX_CALLS
    return list(dict.fromkeys(out)), list(dict.fromkeys(opened)), unread
