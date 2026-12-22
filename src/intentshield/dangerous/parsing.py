"""Reading a command line into stages: here-documents, quotes, comments, substitutions and the shell's own words."""
from __future__ import annotations

import re
import shlex
from bisect import bisect_right
from collections import Counter
from contextvars import ContextVar
from typing import NamedTuple, cast

from intentshield.shell.heredocs import find_heredocs
from intentshield.shell.lexical import _INTERPRETERS as INTERPRETERS
from intentshield.shell.lexical import _SHELLS as SHELLS
from intentshield.shell.lexical import _STDIN_FILES, _step, drop_descriptors

from .core import _MAX, _MAX_STAGES, _MAX_SUBSTITUTIONS, _MAX_TOKENS, _bin, _Stage
from .paths import _CRON, _PERSIST

# --- parsing ---------------------------------------------------------------------------------------------------

_PUNCT = frozenset("|&;()<>")
_SPLIT_OPS = re.compile(r"<\(|>\(|&&|\|\||\|&|;;|<<<|<<|>>|>&|&>>|&>|<&|<>|>\||[<>|&;()]")
# NAME=value, NAME+=value and NAME[index]=value: the words before a command that set a variable for it
_ASSIGN = re.compile(r"^[A-Za-z_]\w{0,60}(?:\[[^\]=]{0,60}\])?\+?=")
_FD_WORD = "/dev/fd/63"   # the word a process substitution is to its command (the name bash gives it)
_OPS = frozenset({"|", "&&", "||", ";", "&", "|&", ";;", "(", ")", "<(", ">("})
_REDIRECTS = frozenset({">", ">>", ">|", "&>", "&>>", "<", "<<<", ">&", "<&", "<>"})

# Shell reserved words that start a command on the same line (``if x; then rm -rf /; fi``, ``{ rm -rf /; }``, ``! rm``):
# the command is what follows them.
_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "coproc"})
_SUDO_LONG = ("--user", "--group", "--host", "--prompt", "--chdir", "--close-from", "--role", "--type", "--other-user",
              "--command-timeout")
_SUDO_VALUED = frozenset({"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-D", "-U", "-T", *_SUDO_LONG})
_ENV_LONG = ("--unset", "--chdir", "--split-string", "--argv0")
_NICE_LONG = ("--adjustment", "--class", "--classdata")
_TIMEOUT_LONG = ("--signal", "--kill-after")
_XARGS_VALUED = frozenset({"-n", "-I", "-L", "-P", "-s", "-d", "-E", "-a", "-J", "--max-args", "--replace", "--max-lines",
                           "--max-procs", "--max-chars", "--delimiter", "--eof", "--arg-file"})
_SHELLS = SHELLS   # one table with the session rules (shell.lexical)
# Programs that run their words, or their input, in a shell on another machine. ``ssh`` is read by its own rules.
REMOTE_SHELLS = frozenset({"autossh", "rsh", "rexec", "remsh", "slogin", "plink", "mosh", "tsh", "gcloud"})
_INTERPRETERS = INTERPRETERS
_FETCHERS = frozenset({"curl", "wget", "fetch", "aria2c", "lwp-download", "http", "https", "xh"})

_SHELL_OPTIONS_WITH_VALUE = frozenset({"--rcfile", "--init-file"})
# A word that may be nothing, or no program, when the command runs: an expansion (``$x``, ``${x}``, ``"$@"``, ``$(echo)``,
# ``$((1))``), the empty brace list ``{,}``, or the name that stands for a process substitution.
_MAYBE_NOTHING = re.compile(r"\$\w+|\$[@*]|\$\{[^}]*\}|\$\(.*\)|`.*`|\{,\}|" + re.escape(_FD_WORD), re.S)


def _shell_options_end(args: list[str], start: int = 0) -> int:
    """The index of the first word of a shell's own words that is no option, as the shell reads them: ``-x`` and ``+x`` are
    options, ``-o NAME``, ``+O NAME`` and ``--rcfile FILE`` take the next word, ``--`` and ``-`` end the options."""
    k = start
    while k < len(args):
        a = args[k]
        if a in ("--", "-"):
            return k + 1
        if len(a) < 2 or a[0] not in "-+":
            break
        k += 2 if a in _SHELL_OPTIONS_WITH_VALUE or not a.startswith("--") and a[-1] in "oO" else 1
    return min(k, len(args))


def shell_code_indexes(argv: list[str]) -> list[int]:
    """The indexes of the words a shell started with ``-c`` (``bash -c``, ``sh -xc``) may run as its code, first the word after
    the option. Options may follow ``-c`` (``bash -c -x 'CODE'``, ``sh -c -- 'CODE'``, ``bash -c -o pipefail 'CODE'``), and then
    the code is the first word that is none; a word that may be nothing (``bash -c $x 'CODE'``, ``bash -c "$@" 'CODE'``) leaves
    the next word as the code. Every word that may be the code is given, so a reader judges each. Empty when there is no ``-c``.
    The one reader of ``-c`` for the text rules and for ``find -exec``."""
    for k, a in enumerate(argv[1:], 1):
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:] and k + 1 < len(argv):
            found: list[int] = []
            j = k + 1
            while j < len(argv) and len(found) < len(argv):
                found.append(j)
                later = _shell_options_end(argv, j)
                if j < later < len(argv):
                    j = later
                elif (not argv[j] or _MAYBE_NOTHING.fullmatch(argv[j])) and j + 1 < len(argv):
                    j += 1
                else:
                    break
            return found
    return []


def _escaped(data: str, at: int) -> bool:
    """True when the character at ``at`` has an odd number of backslashes before it: the shell reads it as text."""
    k = at
    while k and data[k - 1] == "\\":
        k -= 1
    return (at - k) % 2 == 1


def _substitutions(data: str) -> list[tuple[int, int]]:
    """The spans of the command substitutions ``$(...)`` (with the parentheses inside them matched) and backticks in ``data``.
    An unclosed one runs to the end of the text. One whose first character is escaped (``\\$(x)``) is text."""
    spans: list[tuple[int, int]] = []
    n, i = len(data), 0
    while len(spans) <= _MAX_SUBSTITUTIONS and i < n:
        a, b = data.find("$(", i), data.find("`", i)
        if a < 0 and b < 0:
            break
        if 0 <= a and (b < 0 or a < b) and _escaped(data, a):
            i = a + 2
            continue
        if 0 <= b and (a < 0 or b < a) and _escaped(data, b):
            i = b + 1
            continue
        if b < 0 or 0 <= a < b:
            if data.startswith("$((", a):  # arithmetic: what is inside is read when it holds a substitution of its own
                i = a + 3
                continue
            depth, j = 1, a + 2
            while j < n and depth:
                depth += (data[j] == "(") - (data[j] == ")")
                j += 1
            spans.append((a + 2, j - 1 if depth == 0 else j))
            i = j
        else:
            j = data.find("`", b + 1)
            spans.append((b + 1, n if j < 0 else j))
            i = n if j < 0 else j + 1
    return spans


def _strip_keywords(argv: list[str]) -> list[str]:
    """``argv`` without the reserved words at its front (``then``, ``do``, ``{``, ``!``...) and without ``function NAME``."""
    i = 0
    while i < len(argv):
        if argv[i] == "coproc" and argv[i + 2:i + 3] == ["{"]:   # coproc NAME { list; }: the group runs
            i += 2
        elif argv[i] in _KEYWORDS:
            i += 1
        elif argv[i] == "function" and i + 1 < len(argv):
            i += 2
        else:
            break
    return argv[i:]


_REDIRECT_OPERAND = re.compile(r"(?:\d{0,2}|&)(?:>>?|<<?<?-?|>&|<&|<>|>\|)[ \t]*(?:'[^']*'|\"[^\"]*\"|\\.|[^\s;&|()<>'\"\\])+")
_COMMAND_WORDS = re.compile(r"[\s;&|()<>`$]+")


def _without_redirect_operands(head: str) -> str:
    """``head`` with each redirect and its operand (``> deploy.sh``, ``<<'EOF'``) taken out. Only an operator the shell reads
    as one counts: a ``<<`` or ``>`` inside quotes is text (``echo 'a<<b'; bash <<'EOF'``), and what follows it on the line is
    still read."""
    out: list[str] = []
    stack: list[str] = []
    i, n = 0, len(head)
    while i < n:
        top = stack[-1] if stack else ""
        if top in ("'", '"', "${"):
            j = _step(head, i, stack)
        elif head[i] in "<>&0123456789" and (m := _REDIRECT_OPERAND.match(head, i)):
            out.append(" ")
            i = m.end()
            continue
        elif head[i] in "'\"\\$`()}]":
            j = _step(head, i, stack)
        else:
            j = i + 1
        out.append(head[i:j])
        i = j
    return "".join(out)


def _runs(head: str, names: frozenset[str]) -> bool:
    """True when a word of ``head`` (the line that holds a here-document operator) names one of the programs ``names``. The
    words that follow a redirect operator (``> deploy.sh``, ``<<'EOF'``) are file names and delimiters, not programs, and a
    file name that ends in ``.sh`` is not a shell."""
    for word in _COMMAND_WORDS.split(_without_redirect_operands(head)):
        if word and _bin(word.strip("'\"\\")) in names:
            return True
    return False


_SOURCE = frozenset({".", "source"})


def _sources_stdin(head: str) -> bool:
    """``. /dev/stdin <<EOF``: the shell reads the here-document as commands, as ``bash <<EOF`` does."""
    return any(name in head for name in _STDIN_FILES) and _runs(head, _SOURCE)


def _line_numbers(text: str) -> list[int]:
    """Where each line of ``text`` starts."""
    starts, pos = [0], text.find("\n")
    while pos >= 0:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _strip_heredocs(text: str, kept: list[int] | None = None) -> str:
    """Drops here-document bodies (text for a file or a program's stdin) unless the line starts a shell, which reads its body as
    commands (``bash <<'EOF'``, ``cat <<EOF | sh``). A body with no terminator line stays: the lines are read
    as commands, as if the here-document were not there. ``kept`` gets the number of each line of ``text`` that stays."""
    kept = [] if kept is None else kept
    docs = [d for d in find_heredocs(text) if d.terminated]
    lines = text.split("\n")
    if not docs:
        kept.extend(range(len(lines)))
        return text
    starts = _line_numbers(text)
    dropped: set[int] = set()
    for d in docs:
        first, last = bisect_right(starts, d.body_start) - 1, bisect_right(starts, d.body_end) - 1
        head = text[d.line_start:d.body_start]
        dropped.update([last] if _runs(head, _SHELLS) or _sources_stdin(head) else range(first, last + 1))
    keep = [k for k in range(len(lines)) if k not in dropped]
    kept.extend(keep)
    return "\n".join(lines[k] for k in keep)


_CODE_RUNNERS = _SHELLS | _INTERPRETERS | frozenset({"eval", "su", "ssh", "watch", "xargs", "source", ".", "awk", "gawk", "mawk",
                                                     "nawk",
                                                      "parallel", "osascript", "expect", "at", "batch"})
_CMD_END = frozenset(";|&()`\n")


def _blank_heredocs(buf: list[str]) -> None:
    """Blanks the body of a quoted here-document (plain text, the shell expands nothing in it) unless its line starts a
    program. The quotes of an unquoted body are dropped so an apostrophe in it is not read as a quote. The same for a body with
    no terminator line, which runs to the end of the text: its quotes are text to the shell, and what is in it is not data."""
    text = "".join(buf)
    for d in find_heredocs(text):
        if _runs(text[d.line_start:d.body_start], _CODE_RUNNERS):
            continue
        end = max(d.body_start, d.body_end - 1) if d.terminated else len(buf)
        for k in range(d.body_start, end):
            if buf[k] != "\n" and (d.quoted and d.terminated or buf[k] in "'\""):
                buf[k] = " "


# Where a double-quoted string ends is read in two ways. The shell's way: a ``$(...)`` or a backtick pair in the string has
# quotes of its own. The plain way: the string ends at the next ``"``. The shell's way is right for text the shell accepts, and
# this reader does not know every construct of the shell (a here-document or a ``case`` pattern inside the substitution), so
# when the two ways give different ends ``assess_shell`` reads the command both ways and the stricter verdict counts.
NESTED_QUOTES: ContextVar[bool] = ContextVar("intentshield_nested_quotes", default=True)
# Set by ``assess_shell`` to a list that gets an entry when the two ways differ somewhere in the command.
QUOTES_DIFFER: ContextVar[list[bool] | None] = ContextVar("intentshield_quotes_differ", default=None)


def _quotes_differ() -> None:
    seen = QUOTES_DIFFER.get()
    if seen is not None and not seen:
        seen.append(True)


def _double_quote_end(text: str, i: int, depth: int = 0) -> int:
    """The index of the ``"`` that closes the double quote opened before ``i`` (``len(text)`` when none does). A ``$(...)`` in
    the string opens a new quoting context, so a ``"`` inside it does not close the string (``"$(echo "'")"`` is one string),
    and neither does one between backticks. Eight levels are followed; deeper ones are read as the string itself. In the
    plain reading (``NESTED_QUOTES`` off) the string ends at the next ``"``."""
    n = len(text)
    nested = NESTED_QUOTES.get()
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i
        elif nested and c == "$" and text[i + 1:i + 2] == "(" and depth < 8:
            j = _substitution_end(text, i + 2, depth + 1)
            if '"' in text[i:j]:
                _quotes_differ()
            i = j + 1
        elif nested and c == "$" and text[i + 1:i + 2] == "{" and depth < 8:
            # "${x:-"'"}": in bash the word of a parameter expansion has quotes of its own, as a substitution has
            j = _brace_end(text, i + 2, depth + 1)
            if '"' in text[i:j] or "'" in text[i:j]:
                _quotes_differ()
            i = j + 1
        elif nested and c == "`":
            j = i + 1
            while j < n and text[j] != "`":
                j += 2 if text[j] == "\\" else 1
            if '"' in text[i:j]:
                _quotes_differ()
            i = j + 1
        else:
            i += 1
    return n


def _brace_end(text: str, i: int, depth: int) -> int:
    """The index of the ``}`` that closes the ``${`` opened before ``i`` inside a double-quoted string (``len(text)`` when none
    does), as bash reads it: past quoted strings of both kinds, substitutions, backticks and inner ``${...}``."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "}":
            return i
        elif c == "'":
            j = text.find("'", i + 1)
            i = (n if j < 0 else j) + 1
        elif c == '"':
            i = _double_quote_end(text, i + 1, depth) + 1
        elif c == "`":
            i += 1
            while i < n and text[i] != "`":
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif c == "$" and text[i + 1:i + 2] in ("(", "{") and depth < 8:
            i = (_substitution_end if text[i + 1] == "(" else _brace_end)(text, i + 2, depth + 1) + 1
        else:
            i += 1
    return n


def _substitution_end(text: str, i: int, depth: int) -> int:
    """The index of the ``)`` that closes the ``$(`` opened before ``i`` (``len(text)`` when none does), past the quoted
    strings and the parentheses inside it."""
    n, level, start = len(text), 0, i
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'" and text[i - 1:i] == "$" and i > start:   # $'...': a backslash escapes in it
            i += 1
            while i < n and text[i] != "'":
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif c == "'":
            j = text.find("'", i + 1)
            i = (n if j < 0 else j) + 1
        elif c == '"':
            i = _double_quote_end(text, i + 1, depth) + 1
        elif c == "#" and (i == start or text[i - 1] in _COMMENT_BEFORE) and (j := text.find("\n", i)) >= 0:
            # a comment: its quotes and parentheses are text. Only when a line break ends it: the stages are also given text
            # whose line breaks are already ``;``, where a ``#`` would take the rest of the command with it
            i = j
        elif c == ")" and not level:
            return i
        else:
            level += (c == "(") - (c == ")")
            i += 1
    return n


_COMMENT_BEFORE = frozenset(" \t\n;&|()")


def _mask_data(text: str) -> str:
    """``text`` with the inside of single-quoted strings and of quoted here-documents blanked, same length. The shell
    reads those as data (a commit message, an ``echo``), so a command or a payload spelled in one is not a command
    here. Left as it is when a program that runs text comes first in the same command (``bash -c '...'``, ``python -c``,
    ``ssh host '...'``) or takes the output (``echo '...' | sh``), and when the text names a startup file or a
    scheduler, where written text runs later."""
    if "'" not in text and "<<" not in text or _PERSIST.search(text) or _CRON.search(text):
        return text
    buf = list(text)
    _blank_heredocs(buf)
    text = "".join(buf)
    cmds: list[tuple[bool, list[tuple[int, int]]]] = []  # (has a code word, spans to blank) per simple command
    spans: list[tuple[int, int]] = []
    runs = [False]
    nxt: list[bool] = []  # the command ends in a pipe
    cur, n, i = "", len(text), 0

    def end_word() -> None:
        nonlocal cur
        if cur and (cur in (".", "-S", "--split-string") or _bin(cur) in _CODE_RUNNERS):
            runs[0] = True
        cur = ""

    def end_cmd(piped: bool) -> None:
        nonlocal spans
        end_word()
        cmds.append((runs[0], spans))
        nxt.append(piped)
        spans, runs[0] = list[tuple[int, int]](), False

    while i < n:
        c = text[i]
        if c == "\\":
            cur += text[i:i + 2] if text[i + 1:i + 2] != "\n" else ""
            i += 2
        elif c == '"':
            j = _double_quote_end(text, i + 1)
            cur += text[i + 1:j]
            i = j + 1
        elif c == "'" or c == "$" and text[i + 1:i + 2] == "'":
            a = i + (2 if c == "$" else 1)
            j = a
            while j < n and text[j] != "'":
                j += 2 if c == "$" and text[j] == "\\" else 1
            if j >= n:  # never closed: an apostrophe, not a quote
                cur += c
                i += 1
                continue
            if not runs[0]:
                spans.append((a, j))
            cur += text[a:j]
            i = j + 1
        elif c == "#" and not cur:
            while i < n and text[i] != "\n":
                i += 1
        elif c in " \t":
            end_word()
            i += 1
        elif c in _CMD_END:
            piped = c == "|" and text[i - 1:i] != "|" and text[i + 1:i + 2] != "|"
            end_cmd(piped)
            i += 1
        else:
            cur += c
            i += 1
    end_cmd(False)
    for k, (_, sp) in enumerate(cmds):
        if nxt[k] and k + 1 < len(cmds) and cmds[k + 1][0]:  # its output goes to a program that runs text
            continue
        for a, b in sp:
            for x in range(a, b):
                if buf[x] != "\n":
                    buf[x] = " "
    return "".join(buf)


_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.){0,2000})'")
_ANSI_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
                "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _decode_ansi_c(match: re.Match[str]) -> str:
    """``$'\\x72m'`` is the word ``rm`` to bash: the quoted text with its escapes decoded, as a plain single-quoted word."""
    body, out, i = match[1], list[str](), 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        n = body[i + 1]
        if n in _ANSI_SIMPLE:
            out.append(_ANSI_SIMPLE[n])
            i += 2
        elif n in "xuU" or n in "01234567":
            digits, base, width = ("", 16, {"x": 2, "u": 4, "U": 8}[n]) if n in "xuU" else (n, 8, 3)
            j = i + 2
            while j < len(body) and len(digits) < width and body[j] in ("0123456789abcdefABCDEF" if base == 16 else "01234567"):
                digits += body[j]
                j += 1
            try:
                out.append(chr(int(digits, base)) if digits else "\\" + n)
            except (ValueError, OverflowError):
                out.append("?")
            i = j
        else:
            out.append("\\" + n)
            i += 2
    return "'" + "".join(out).replace("'", "'\\''") + "'"


def _decode_ansi_words(text: str) -> str:
    """``text`` with each ``$'...'`` word that the shell reads as one (outside single and double quotes, in a command
    substitution too) decoded by :func:`_decode_ansi_c`. A ``$'`` inside quotes is text: it belongs to the shell that is given
    the quoted text, and is decoded when that text is read in its turn (``bash -c 'rm -rf $'"'"'\\x2f'"'"''``)."""
    out: list[str] = []
    stack: list[str] = []
    i, n = 0, len(text)
    while i < n:
        top = stack[-1] if stack else ""
        if top not in ("'", '"') and text.startswith("$'", i) and (m := _ANSI_C.match(text, i)):
            out.append(_decode_ansi_c(m))
            i = m.end()
            continue
        j = _step(text, i, stack)
        out.append(text[i:j])
        i = j
    return "".join(out)


def _unescape_in_double_quotes(text: str) -> str:
    """``text`` with the backslash taken off a ``$`` and a backtick inside double quotes. The shell takes it off there and the
    tokenizer keeps it, so that the word a shell is given would read ``\\$(rm -rf /)``, which is text, where the shell is given
    ``$(rm -rf /)``, which it runs (``bash -c "echo \\"\\$(rm -rf /)\\""``)."""
    if "\\$" not in text and "\\`" not in text or '"' not in text:
        return text
    out: list[str] = []
    stack: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if stack and stack[-1] == '"' and text[i] == "\\" and text[i + 1:i + 2] in ("$", "`"):
            out.append(text[i + 1])
            i += 2
            continue
        j = _step(text, i, stack)
        out.append(text[i:j])
        i = j
    return "".join(out)


def _plain_locale_quotes(text: str) -> str:
    """``text`` with the ``$`` taken off each ``$"..."`` outside quotes: the shell reads it as ``"..."`` (a string to
    translate), so ``rm -rf $"/"`` is ``rm -rf "/"``."""
    if '$"' not in text:
        return text
    out: list[str] = []
    stack: list[str] = []
    i, n = 0, len(text)
    while i < n:
        top = stack[-1] if stack else ""
        if top not in ("'", '"') and text.startswith('$"', i) and text[i - 1:i] != "$" and not _escaped(text, i):
            i += 1
            continue
        j = _step(text, i, stack)
        out.append(text[i:j])
        i = j
    return "".join(out)


_CONTINUATION = re.compile(r"\\\r?\n")
_JOIN_SPECIAL = re.compile(r"['\"\\$`()#}\]]")
_IFS = re.compile(r"\$\{IFS\}(?:\$\d)?|\$IFS(?![A-Za-z0-9_])(?:\$\d)?")
_WORD_CHAR = re.compile(r"[\w./~$@%+=:,-]")


def _lexical(text: str, comments: bool) -> str:
    """``text`` with the spellings that the shell reads as nothing removed: empty quotes inside a word (``r''m`` is ``rm``), a
    backslash before a letter (``\\rm``) and, with ``comments``, a comment after a command. From a quote that is never closed
    on, the text is left as it is, so the parser sees what it saw."""
    out: list[str] = []
    i, n = 0, len(text)
    tail = 0   # up to here: what follows a ``;``, ``&`` or ``|`` in a comment, read as commands with its quotes taken as text
    while i < n:
        c = text[i]
        if i < tail and (c in "'\"`" or c == "$" and text[i + 1:i + 2] == "'"):
            out.append(" ")
            i += 1
        elif c == "\\":
            if text[i + 1:i + 2].isalpha() and text[i + 1:i + 2].isascii():  # \rm is rm, r\m is rm
                out.append(text[i + 1])
            else:
                out.append(text[i:i + 2])
            i += 2
        elif c in "'\"" or c == "$" and text[i + 1:i + 2] == "'":
            start = i + 1 if c != "$" else i + 2
            quote = text[start - 1]
            j = start
            while j < n and text[j] != quote:
                j += 2 if text[j] == "\\" and (quote == '"' or c == "$") else 1
            if j >= n:   # never closed: what is before it was read, and the rest is left as it is
                return "".join(out) + text[i:]
            empty = j == start and c != "$"
            before = out[-1][-1:] if out else ""
            if empty and (_WORD_CHAR.match(before) or _WORD_CHAR.match(text[j + 1:j + 2])):
                i = j + 1
                continue
            out.append(text[i:j + 1])
            i = j + 1
        elif comments and c == "#" and (i == 0 or text[i - 1] in " \t\n;&|(<>"):
            end = text.find("\n", i)
            end = n if end < 0 else end
            while i < end and text[i] not in ";&|":
                i += 1
            tail = end   # the shell reads all of it to the end of the line as a comment; what follows an operator is read anyway
        else:
            out.append(c)
            i += 1
    return "".join(out)


# Variables a shell has set, so that a default after ``:-`` does not apply and ``${HOME:-/x}`` is still the home directory.
_SET_VAR = r"(?!(?:HOME|USERPROFILE|PWD|USER|LOGNAME|SHELL|PATH)\b)"
_EMPTY_EXPANSION = re.compile(r"\$[@*]|\$\(\s*(?:(?:true|false|:)\s*)?\)|`\s*(?:true|false|:)\s*`|\$\{" + _SET_VAR
                              + r"[A-Za-z_]\w{0,40}:?[-=]\}")
_DEFAULT_EXPANSION = re.compile(r"\$\{" + _SET_VAR + r"[A-Za-z_]\w{0,40}:?[-=]([^}$`'\"\\\s]{1,60})\}")


def _join_lines(text: str) -> str:
    """``text`` with each backslash before a newline taken out with it, so that ``rm \\<newline> -rf /`` is one command, as the
    shell reads it. Not in single quotes (the shell keeps it there; the shell that is given the text joins it, when that text is
    read in its turn) and not in a comment: a comment runs to the end of its line whatever it ends in, and the next line is a
    command (``# note \\<newline>cat ~/.ssh/id_rsa``). Not in the body of a here-document with a quoted delimiter either: the
    shell joins nothing there and tests each line as it stands for the terminator, so ``cat <<'EOF'`` with a body line that ends
    in a backslash still ends at ``EOF``. The ends of those bodies are found before any line is joined, which an unquoted body
    before them can make wrong (its lines are joined before its terminator is looked for), so where skipping the bodies changes
    the text, the plain reading (``NESTED_QUOTES`` off) joins them as before and the stricter verdict counts."""
    if "\\" not in text or "\n" not in text:
        return text
    bodies = _quoted_bodies(text) if "<<" in text else []
    if not bodies:
        return _join_outside(text, [])
    joined = _join_outside(text, [])
    if not NESTED_QUOTES.get():
        return joined
    kept = _join_outside(text, bodies)
    if kept != joined:
        _quotes_differ()
    return kept


def _quoted_bodies(text: str) -> list[tuple[int, int]]:
    """Where the body of each here-document of ``text`` with a quoted delimiter and a terminator line starts and ends, for the
    bodies that hold a character the joining reads: a backslash before a newline, a quote, a backtick or a ``$``."""
    return [(d.body_start, d.body_end) for d in find_heredocs(text)
            if d.quoted and d.terminated and _JOIN_SPECIAL.search(text, d.body_start, d.body_end)]


def _join_outside(text: str, bodies: list[tuple[int, int]]) -> str:
    """``text`` with each backslash before a newline taken out with it outside single quotes, comments and ``bodies`` (spans
    that are skipped whole, in order)."""
    out: list[str] = []
    stack: list[str] = []
    last = i = 0
    n = len(text)
    k = 0
    while i < n:
        while k < len(bodies) and i >= bodies[k][0]:
            i = max(i, bodies[k][1])
            k += 1
        if i >= n:
            break
        if stack and stack[-1] == "'":
            end = text.find("'", i)
            i = n if end < 0 else end + 1
            stack.pop()
            continue
        m = _JOIN_SPECIAL.search(text, i, bodies[k][0] if k < len(bodies) else n)
        if not m:
            if k < len(bodies):
                i = bodies[k][0]
                continue
            break
        i, c = m.start(), m[0]
        if c == "\\":
            if joined := _CONTINUATION.match(text, i):
                out.append(text[last:i])
                last = i = joined.end()
            else:
                i += 2
        elif c == "#":
            if (not stack or stack[-1] not in ('"', "${")) and (i == 0 or text[i - 1] in " \t\n;&|(<>"):
                end = text.find("\n", i)
                i = n if end < 0 else end
            else:
                i += 1
        else:
            i = _step(text, i, stack)
    out.append(text[last:])
    return "".join(out)


def _blank_comments(text: str) -> str:
    """``text`` with each comment blanked (same length): from a ``#`` that starts a word, outside quotes, to the end of its
    line. The shell runs nothing in it, and a backtick in it must not pair with one that stands in a command."""
    if "#" not in text:
        return text
    buf = list(text)
    stack: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if stack and stack[-1] == "'":
            end = text.find("'", i)
            i = n if end < 0 else end + 1
            stack.pop()
            continue
        m = _JOIN_SPECIAL.search(text, i)
        if not m:
            break
        i, c = m.start(), m[0]
        if c == "\\":
            i += 2
        elif c == "#":
            if (not stack or stack[-1] not in ('"', "${", "`")) and (i == 0 or text[i - 1] in " \t\n;&|(<>"):
                end = text.find("\n", i)
                end = n if end < 0 else end
                buf[i:end] = " " * (end - i)
                i = end
            else:
                i += 1
        else:
            i = _step(text, i, stack)
    return "".join(buf)


def _normalise(text: str) -> str:
    """The text as the shell reads it: NUL bytes dropped (bash ignores them in a script), line continuations joined
    (``rm \\<newline> -rf /``, but not in a comment), form feed and vertical tab read as blanks, ``$IFS`` read as a blank, the
    expansions that are empty where they stand (``$@``, ``$()``, ``${X:-}``) dropped, a default that is spelled out
    (``${RM:-rm}``) read as that word, and empty quotes inside words dropped."""
    if "\x00" in text:
        text = text.replace("\x00", "")
    text = _join_lines(text)
    if "$" in text or "`" in text:
        text = _EMPTY_EXPANSION.sub("", text)
        text = _DEFAULT_EXPANSION.sub(r"\1", text)
    text = _plain_locale_quotes(text)
    if "\x0b" in text or "\x0c" in text:
        text = text.replace("\x0b", " ").replace("\x0c", " ")
    if "IFS" in text:
        text = _IFS.sub(lambda m: " \\" if text[m.end():m.end() + 1] == "#" else " ", text)   # ``$IFS#x`` is no comment
    if "''" in text or '""' in text or "\\" in text:
        text = _lexical(text, comments=False)
    return text


_SUBST_SAFE = re.compile(r"[^\w ./~@:=,+-]")


def _arithmetic_end(text: str, i: int) -> int:
    """The index after the ``))`` that closes the ``$((`` at ``i``, or -1 when it is no arithmetic expansion. Bash takes
    ``$((...))`` for arithmetic only when it ends in ``))`` and the parentheses between are balanced; ``$((cmd) | other)`` and
    ``$((a) && (b))`` are command substitutions, and their commands run."""
    depth, j, n = 0, i + 3, len(text)
    while j < n:
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return j + 2 if text.startswith("))", j) else -1
            depth -= 1
        j += 1
    return -1


def _arithmetic_bodies(data: str, text: str) -> list[str]:
    """What stands inside each ``$((...))`` of ``data``, taken from ``text`` (the same text before its quoted data was masked).
    A shell computes it and runs nothing in it, but the rules read it as a command too, as they did when the parentheses ended
    the command: ``echo $((rm -rf ~))`` keeps its verdict, and ``$((n + 1))`` is a command no rule knows."""
    out: list[str] = []
    i = data.find("$((")
    while i >= 0 and len(out) < _MAX_SUBSTITUTIONS:
        j = -1 if _escaped(data, i) else _arithmetic_end(data, i)
        if j > 0:
            out.append(text[i + 3:j - 2])
        i = data.find("$((", j if j > 0 else i + 3)
    return out


_BRACE_QUOTES = re.compile(r"[\"'`]")


def _plain_substitutions(inside: str) -> str:
    """The inside of a double-quoted string with only plain characters kept in each ``$(...)`` and backtick pair of it, and
    with no quotes in the word of a ``${...}``."""
    out: list[str] = []
    i, n = 0, len(inside)
    while i < n:
        c = inside[i]
        if c == "\\":
            out.append(inside[i:i + 2])
            i += 2
        elif c == "$" and inside[i + 1:i + 2] == "(":
            j = _substitution_end(inside, i + 2, 1)
            out.append("$(" + _SUBST_SAFE.sub("_", inside[i + 2:j]) + ")")
            i = j + 1
        elif c == "$" and inside[i + 1:i + 2] == "{":   # "${x:-"'"}": the word's own quotes go, the rest of it stays
            j = _brace_end(inside, i + 2, 1)
            out.append("${" + _BRACE_QUOTES.sub("_", inside[i + 2:j]) + "}")
            i = j + 1
        elif c == "`":
            j = i + 1
            while j < n and inside[j] != "`":
                j += 2 if inside[j] == "\\" else 1
            out.append("`" + _SUBST_SAFE.sub("_", inside[i + 1:j]) + "`")
            i = j + 1
        else:
            out.append("_" if c == '"' else c)
            i += 1
    return "".join(out)


def _wrap_substitutions(text: str) -> str:
    """``text`` with each ``$(...)`` and each backtick pair that stands in a word outside quotes put in double quotes, with only
    plain characters kept inside, so that the parentheses, and the quotes and newlines of the code inside, do not end the command:
    ``rm -rf $(echo x) /`` is ``rm -rf`` of two words, not ``rm -rf $`` and a command ``/``. The code inside is read on its own
    from the unchanged text. An arithmetic expansion ``$((...))`` is one word in the same way (``head -n $((1)) FILE``)."""
    if "$(" not in text and "`" not in text and "${" not in text:
        return text
    out: list[str] = []
    quote = ""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and quote != "'":
            out.append(text[i:i + 2])
            i += 2
        elif quote:
            if c == quote:
                quote = ""
            out.append(c)
            i += 1
        elif c == '"' and '"' in text[i + 1:(j := _double_quote_end(text, i + 1))].replace('\\"', ""):
            # "$(echo "x")": the quotes inside the substitution are its own, so only plain characters of it are kept, as for
            # one that stands outside quotes
            out.append('"' + _plain_substitutions(text[i + 1:j]) + '"')
            i = j + 1
        elif c in "'\"":
            quote = c
            out.append(c)
            i += 1
        elif c == "$" and text.startswith("$((", i):   # $((1+2)): one word of the command, whatever is in its parentheses
            j = _arithmetic_end(text, i)
            if j < 0:   # $((cmd) | other): a command substitution that begins with a subshell, read as the commands it holds
                out.append(c)
                i += 1
            else:
                out.append('"$((' + _SUBST_SAFE.sub("_", text[i + 3:j - 2]) + '))"')
                i = j
        elif c == "$" and text.startswith("$(", i):
            depth, j = 1, i + 2
            while j < n and depth:
                depth += (text[j] == "(") - (text[j] == ")")
                j += 1
            if NESTED_QUOTES.get() and (end := _substitution_end(text, i + 2, 0) + 1) != (j if not depth else n + 1):
                # $(echo ")"): a parenthesis in a string of the code does not close it; the plain reading counts it
                _quotes_differ()
                depth, j = int(end > n), min(end, n)
            if depth:  # never closed: left as it is
                out.append(text[i:])
                break
            out.append('"$(' + _SUBST_SAFE.sub("_", text[i + 2:j - 1]) + ')"')
            i = j
        elif c == "`":
            j = i + 1
            while j < n and text[j] != "`":
                j += 2 if text[j] == "\\" else 1
            if j >= n:  # never closed: left as it is
                out.append(text[i:])
                break
            out.append('"`' + _SUBST_SAFE.sub("_", text[i + 1:j]) + '`"')
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


# A semicolon that is a word of its own, escaped or quoted (``\;``, ``';'``, ``";"``), is an argument and not the end of the
# command: it ends the command that ``find -exec`` and ``tmux`` run, and the rest of the line is still theirs. It is put out of
# the way of the lexer under a name of its own and put back after.
_SEMI_WORD = re.compile(r"(?<![^\s])(?:\\;|';'|\";\")(?![^\s])")
_SEMI_FORMS = {"\\;": "\x01A\x01", "';'": "\x01B\x01", '";"': "\x01C\x01",
               "\\(": "\x01D\x01", "'('": "\x01E\x01", '"("': "\x01F\x01",
               "\\)": "\x01G\x01", "')'": "\x01H\x01", '")"': "\x01I\x01"}
_SEMI_BACK = {v: k for k, v in _SEMI_FORMS.items()}
_SEMI_MARK = re.compile("\x01[A-I]\x01")
# An escaped or quoted parenthesis is read as the shell's own ``(``, so a command after it is never missed:
# ``watch \( rm -rf ~ \)`` runs one. That cuts ``find / \( -type f \) -delete`` in two, so with ``FIND_GROUPS`` on the parenthesis
# is an argument like the ``;`` above. ``assess_shell`` reads a command that may hold such a ``find`` both ways and the stricter
# verdict counts.
FIND_GROUPS: ContextVar[bool] = ContextVar("intentshield_find_groups", default=False)
_GROUP_WORD = re.compile(r"(?<![^\s])(?:\\[;()]|'[;()]'|\"[;()]\")(?![^\s])")
_MAY_GROUP = re.compile(r"[\\'\"][()]")


def may_group(text: str) -> bool:
    """``text`` may hold a ``find`` with a parenthesis among its tests."""
    return "find" in text.lower() and _MAY_GROUP.search(text) is not None


def _mark_words(text: str) -> str:
    """``text`` with each ``;`` that is a word of its own (and with ``FIND_GROUPS`` each parenthesis) under its mark."""
    if FIND_GROUPS.get():
        return _GROUP_WORD.sub(lambda m: _SEMI_FORMS[m[0]], text)
    return _SEMI_WORD.sub(lambda m: _SEMI_FORMS[m[0]], text) if ";" in text else text


def _unsemi(token: str) -> str:
    """``token`` with the marks of ``_mark_words`` put back: one mark alone is the argument ``;``, ``(`` or ``)``."""
    if "\x01" not in token:
        return token
    if token in _SEMI_BACK:
        return _SEMI_BACK[token].strip("\\'\"")
    return _SEMI_MARK.sub(lambda m: _SEMI_BACK[m[0]], token)


class Payload(NamedTuple):
    """One quoted word of a command line that holds text for a shell: a here-document in it (``bash -c 'cat <<EOF ...'``), or
    a single-quoted part with a command substitution in it (``bash -c 'git commit -m '"'"'`rm`'"'"''``)."""
    given: str    # the text the shell is given: the word with its quotes taken off and its newlines kept
    written: str  # the word as it stands in the command line, quotes and all
    start: int    # where ``written`` starts in ``source``, or -1 when reading changed the text before the stages saw it
    source: str   # the text the stages were given


# What the stages made of the quoted words of the command line that is being read, kept for the shells that are given them.
# The stages read a newline as ``;`` and take the quotes off, which turns the body of ``bash -c 'cat <<EOF ...'`` into commands
# and puts the inside of a single-quoted part where the outer shell would expand it. A word is entered here, under the word the
# stages read, only when that word can come from one text alone: it was found once, as one quoted word, and no word the stages
# read the same way came from anywhere else. A key whose value is None was found with two texts, or with another spelling of
# the same word: it is read as the stages have it. That can only make the verdict stricter, since nothing is skipped or blanked
# for it. The record is a context variable because the stages are read before the shells they feed, in another function, and
# one call reads many texts (each ``bash -c`` string in its turn): ``assess_shell`` sets it, and the readers of a text look up
# only the words that text gave.
PAYLOADS: ContextVar[dict[str, Payload | None] | None] = ContextVar("intentshield_payloads", default=None)
# Each word whose text a shell was given through :func:`payload`: (where it starts, the word, the text it is in).
PAYLOADS_READ: ContextVar[list[tuple[int, str, str]] | None] = ContextVar("intentshield_payloads_read", default=None)


def _quoted_words(text: str) -> list[tuple[int, str]]:
    """The words of ``text`` that hold a quoted string, as written, with where each starts: runs of quoted strings and other
    characters up to an unquoted blank or operator character (``'a'"b"c`` is one word)."""
    found: list[tuple[int, str]] = []
    i, n = 0, len(text)
    start, quoted = 0, False
    while i <= n:
        c = text[i] if i < n else " "
        if c == "\\":
            i += 2
            continue
        if c in "'\"":
            j = _double_quote_end(text, i + 1) if c == '"' else text.find("'", i + 1)
            if j < 0 or j >= n:
                break
            quoted = True
            i = j + 1
            continue
        if c.isspace() or c in _PUNCT:
            if quoted:
                found.append((start, text[start:i]))
            start, quoted = i + 1, False
        i += 1
    return found


def _holds_payload(word: str) -> bool:
    """A quoted word that a shell may be given with text in it that the stages would misread: one with a newline in it (the
    stages read it as ``;``, which loses where a comment ends, what a backslash before it means and where a here-document's
    body is), or a single-quoted part with a command substitution."""
    return "\n" in word or "'" in word and ("`" in word or "$(" in word)


def _unique(texts: set[Payload], key: str, seen: Counter[str], counts: Counter[str], payloads: dict[str, Payload | None]) -> bool:
    """True when ``key`` has one text: found once as a quoted word, no other word of the line reads the same, and a record
    made before this text was read (a nested command) names the same word."""
    if len(texts) != 1 or seen[key] != counts[key]:
        return False
    if key not in payloads:
        return True
    known = payloads[key]
    return known is not None and known[:2] in [t[:2] for t in texts]


def _note_payloads(text: str, raw: list[str], kept: list[int], given_text: str) -> None:
    """Records in ``PAYLOADS`` each quoted word of ``text`` (before its newlines became ``;``) that holds text for a shell (see
    :class:`Payload`), under the word the stages read, when that word comes only from that string and no line of it was dropped
    as a here-document body (``kept``: the line of the command each line of ``text`` was). ``given_text``: the text the stages
    were given. A word recorded before that this text spells another way loses its record."""
    payloads = PAYLOADS.get()
    if payloads is None:
        return
    candidates = "\n" in text or "'" in text and ("`" in text or "$(" in text)
    if not payloads and not candidates:
        return
    given: dict[str, set[Payload]] = {}
    counts: Counter[str] = Counter()
    starts = _line_numbers(text) if candidates else []
    for at, quoted in _quoted_words(text) if candidates else ():
        first = bisect_right(starts, at) - 1
        lines = kept[first:first + quoted.count("\n") + 1]
        if not _holds_payload(quoted) or quoted.startswith("#") or not lines \
                or lines != list(range(lines[0], lines[0] + len(lines))):
            continue
        if "$'" in quoted and _decode_ansi_words(quoted) != quoted:   # a $'...' this shell decodes: read as the stages have it
            continue
        read = _mark_words(_stage_text(quoted))
        # the text the shell is given: a backslash before CR LF joins the lines here as it does for the stages
        plain = _KEPT_CONTINUATION.sub(lambda m: m[1] + "\\\n", quoted) if "\\\r" in quoted else quoted
        read, plain = _unescape_in_double_quotes(read), _unescape_in_double_quotes(plain.replace("\r", " "))
        try:
            as_read, as_written = _restore_continuations(shlex.split(read)), shlex.split(plain)
        except ValueError:
            continue
        if len(as_read) == 1 and len(as_written) == 1:
            key = _unsemi(as_read[0])
            given.setdefault(key, set()).add(Payload(as_written[0], quoted, at if text == given_text else -1, given_text))
            counts[key] += 1
    if not given and not payloads:
        return
    seen = Counter(word for word in (_unsemi(token) for token in raw) if word in given or word in payloads)
    for key in seen:
        texts = given.get(key, set())
        payloads[key] = next(iter(texts)) if _unique(texts, key, seen, counts, payloads) else None


def payload(word: str) -> str:
    """The text a shell is given in ``word`` (``bash -c WORD``), with its newlines where the stages put ``;``."""
    payloads = PAYLOADS.get()
    found = payloads.get(word) if payloads else None
    if found is None:
        return word
    read = PAYLOADS_READ.get()
    if read is not None and found.start >= 0:
        read.append((found.start, found.written, found.source))
    return found.given


def blank_read_payloads(text: str, data: str, read: list[tuple[int, str, str]]) -> str:
    """``data`` (``text`` with data masked, same length) with the single-quoted parts of each word of ``text`` whose text a shell
    was given (``read``, from :func:`payload`) blanked: the shell that runs the word reads what is in it, with its
    here-documents and its own quotes, and the shell that runs ``text`` expands nothing there."""
    if not read or len(data) != len(text):
        return data
    buf = list(data)
    for at, word, source in read:
        if source != text[:_MAX] or text[at:at + len(word)] != word:
            continue
        i, n = 0, len(word)
        while i < n:
            c = word[i]
            if c == "\\":
                i += 2
            elif c == "'":
                j = word.find("'", i + 1)
                j = n if j < 0 else j
                for k in range(at + i + 1, at + j):
                    if buf[k] != "\n":
                        buf[k] = " "
                i = j + 1
            elif c == '"':
                i = _double_quote_end(word, i + 1) + 1
            else:
                i += 1
    return "".join(buf)


# A backslash before a newline that is still in the text (in single quotes: the shell keeps both) is kept as one character in the
# word the stages read, and put back in its token, so that the shell the word is given to reads the continuation itself.
_KEPT_CONTINUATION = re.compile(r"(?<!\\)((?:\\\\)*)\\\r?\n")
_CONTINUATION_MARK = "\ue0ff"


def _flatten_continuations(text: str) -> str:
    """``text`` with every backslash before a newline taken out with it, in single quotes and comments too: the text that the
    patterns for what a program is given as code read (``perl -e 'fork \\<newline> while 1'``)."""
    return _KEPT_CONTINUATION.sub(r"\1", text) if "\\" in text else text


def _stage_text(text: str) -> str:
    """``text`` as the stages read it: a carriage return is a blank, a newline between commands is ``;``."""
    if "\\" in text:
        text = _KEPT_CONTINUATION.sub(lambda m: m[1] + _CONTINUATION_MARK, text)
    return text.replace("\r", " ").replace("\n", " ; ")


def _restore_continuations(tokens: list[str]) -> list[str]:
    return [t.replace(_CONTINUATION_MARK, "\\\n") if _CONTINUATION_MARK in t else t for t in tokens]


def _drop_final_escape(text: str) -> str:
    """``text`` without a backslash that ends it: with nothing after it to escape, the shell drops it (``cat f\\`` is ``cat f``),
    and the tokenizer raises an error instead."""
    stripped = text.rstrip("\\")
    return text[:-1] if (len(text) - len(stripped)) % 2 else text


def _tokens(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


_Frame = tuple[list[_Stage], list[str], list[tuple[str, str]], bool, int, list[_Stage]]


class _StageBuilder:
    """The stages of a command line as its words and operators arrive.

    A process substitution stands for one word of its command (``cat <(echo hi) FILE``): the command is put aside at ``<(`` and
    goes on after the ``)`` that closes it, with ``_FD_WORD`` where the substitution stood, so it is one stage with all its
    words. The commands inside are stages of their own, kept apart and put after the others, so that a pipe still joins the two
    commands written on either side of it; the stage records the last command of each substitution in ``fed``. ``opened`` has
    an entry for each open parenthesis (None for a plain one), and ``cases`` counts the ``case`` statements open at each level,
    because the ``)`` after a pattern closes nothing."""

    def __init__(self) -> None:
        self.stages: list[_Stage] = []
        self.argv: list[str] = []
        self.redirects: list[tuple[str, str]] = []
        self.piped = self.comment = False
        self.pipeline = self.count = self.fresh = 0
        self.opened: list[_Frame | None] = []
        self.inside: list[_Stage] = []
        self.fed: list[_Stage] = []
        self.cases = [0]

    def flush(self) -> None:
        argv = _strip_keywords(self.argv)
        if argv or self.redirects:
            self.stages.append(_Stage(argv, self.redirects, self.piped, self.pipeline, fed=self.fed))
            self.count += 1
        self.argv, self.redirects, self.piped, self.fed = list[str](), list[tuple[str, str]](), False, list[_Stage]()

    def word(self, token: str) -> None:
        if token in ("case", "esac") and not _strip_keywords(self.argv):
            self.cases[-1] = max(0, self.cases[-1] + (1 if token == "case" else -1))
        self.argv.append(token)

    def operator(self, token: str, redirect: str = "") -> None:
        self.comment = False
        if token in ("<(", ">("):
            before = _strip_keywords(self.argv)
            if redirect:
                self.redirects = [*self.redirects, *_redirect(redirect, _FD_WORD)]
            elif before:
                before = [*before, _FD_WORD]
            self.opened.append((self.stages, before, self.redirects, self.piped, self.pipeline, self.fed))
            self.fresh += _MAX_STAGES + 1   # its pipelines are numbered apart from every other
            self.count += 1                 # so that a text of nothing but open substitutions still ends at the limit
            self.stages, self.argv, self.redirects = list[_Stage](), list[str](), list[tuple[str, str]]()
            self.piped, self.pipeline, self.fed = False, self.fresh, list[_Stage]()
            self.cases.append(0)
            return
        closes = token == ")" and bool(self.opened) and not self.cases[-1]   # in a case, ``)`` ends a pattern
        if closes and self.opened[-1] is not None:
            self.flush()
            self.inside.extend(self.stages)
            last = self.stages[-1:]
            self.stages, self.argv, self.redirects, self.piped, self.pipeline, fed = cast(_Frame, self.opened.pop())
            self.fed = [*fed, *last]
            self.cases.pop()
            return
        if token == "(":
            self.opened.append(None)
        elif closes:
            self.opened.pop()
        self.flush()
        if token in ("|", "|&"):
            self.piped = True
        elif token not in ("(", ")"):
            self.pipeline += 1

    def finish(self) -> list[_Stage]:
        """The stages at the end of the text. The command of a substitution that was never closed is still a command."""
        self.flush()
        stages = self.stages
        for frame in reversed(self.opened):
            if frame is not None:
                self.inside.extend(stages)
                stages, argv, redirects, piped, pipeline, fed = frame
                if argv or redirects:
                    stages.append(_Stage(argv, redirects, piped, pipeline, fed=fed))
        return [*stages, *self.inside]


def _redirect(op: str, target: str) -> list[tuple[str, str]]:
    """A redirect as the rules read it. ``<>`` opens the file for reading and for writing, so it is one of each."""
    return [("<", target), (">", target)] if op == "<>" else [(op, target)]


def _stages(text: str, notes: list[str] | None = None) -> list[_Stage] | None:
    """The simple commands of ``text``, or None when it cannot be tokenized (the caller asks about the command then, and never
    passes it). Unbalanced quotes are read again without the quotes, and a backslash at the end is dropped, as the shell does.
    A reason is added to ``notes`` when a size limit stopped the reading before the end."""
    notes = [] if notes is None else notes
    kept: list[int] = []
    given = text = text[:_MAX]
    text = _strip_heredocs(text, kept)
    if "#" in text:
        text = _lexical(text, comments=True)
    written = text
    text = _mark_words(_stage_text(text))
    text = _unescape_in_double_quotes(text)
    if "$'" in text:
        text = _decode_ansi_words(text)
    text = _wrap_substitutions(text)
    text = drop_descriptors(text)
    try:
        raw = _tokens(_drop_final_escape(text))
    except ValueError:  # unbalanced quotes: read it again without them, so a stray quote does not hide a command
        try:
            raw = _tokens(_drop_final_escape(text.replace("'", " ").replace('"', " ")))
        except ValueError:
            return None
    raw = _restore_continuations(raw)
    _note_payloads(written, raw, kept, given)
    if len(raw) > _MAX_TOKENS:
        notes.append(f"more than {_MAX_TOKENS} words")
    pieces: list[str] = []
    for token in raw[:_MAX_TOKENS]:
        if len(token) > 1 and set(token) <= _PUNCT:
            pieces.extend(_SPLIT_OPS.findall(token))
        else:
            pieces.append(token)
    build = _StageBuilder()
    i = 0
    while i < len(pieces) and build.count < _MAX_STAGES:
        token = pieces[i]
        i += 1
        if token in _OPS:
            build.operator(token)
        elif build.comment:
            continue
        elif token.startswith("#") and not build.argv:
            build.comment = True
        elif token in _REDIRECTS:
            target = pieces[i] if i < len(pieces) else ""
            if target in ("<(", ">("):   # done < <(cmd): the substitution is the file of the redirect, not a word
                i += 1
                build.operator(target, redirect=token)
            elif target not in _OPS and target not in _REDIRECTS:
                i += 1
                build.redirects.extend(_redirect(token, _unsemi(target)))
        else:
            build.word(_unsemi(token))
    stages = build.finish()
    if i < len(pieces) and any(p not in _OPS for p in pieces[i:]):
        notes.append(f"more than {_MAX_STAGES} commands")
    # a stage "piped" only when a pipe, not another operator, came right before it
    return stages
