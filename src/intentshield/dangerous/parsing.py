"""Reading a command line into stages: here-documents, quotes, comments, substitutions and the shell's own words."""
from __future__ import annotations

import re
import shlex
from bisect import bisect_right
from typing import cast

from intentshield.shell.heredocs import find_heredocs
from intentshield.shell.lexical import _INTERPRETERS as INTERPRETERS
from intentshield.shell.lexical import _SHELLS as SHELLS
from intentshield.shell.lexical import _STDIN_FILES, _step, drop_descriptors

from .core import _MAX, _MAX_STAGES, _MAX_SUBSTITUTIONS, _MAX_TOKENS, _bin, _most, _Stage
from .normalise import (
    _PUNCT,
    _closing,
    _decode_ansi_words,
    _lexical,
    _line_numbers,
    _mark_words,
    _restore_continuations,
    _stage_text,
    _unescape_in_double_quotes,
    _unsemi,
    _wrap_substitutions,
    arithmetic_end,
)
from .paths import _CRON, _PERSIST
from .payloads import _note_payloads
from .quotes import _double_quote_end, _escaped
from .scopes import Scopes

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


def reads_stdin_program(argv: list[str]) -> bool:
    """True when the command reads its program from its input: a shell with no script file and no ``-c`` (``bash``, ``sh -s
    ARG``, ``bash -``), a shell whose script is the input by name (``bash /dev/stdin``), and ``. /dev/stdin``."""
    if not argv:
        return False
    name, args = "." if argv[0] == "." else _bin(argv[0]), argv[1:]
    if name in (".", "source"):
        return bool(args) and (args[0] in _STDIN_FILES or args[0] == _FD_WORD)
    if name not in _SHELLS:
        return False
    options = [x for x in args if x.startswith("-") and not x.startswith("--")]
    if any("c" in x[1:] for x in options):
        return False
    script = next(iter(args[_shell_options_end(args):]), None)   # past ``-o pipefail``, ``+x``, ``--``
    return script is None or script in _STDIN_FILES or script == _FD_WORD or any("s" in x[1:] for x in options)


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


def _substitutions(data: str) -> list[tuple[int, int]]:
    """The spans of the command substitutions ``$(...)`` (with the parentheses inside them matched) and backticks in ``data``.
    An unclosed one runs to the end of the text. One whose first character is escaped (``\\$(x)``) is text."""
    spans: list[tuple[int, int]] = []
    n, i = len(data), 0
    closing = _closing(data) if "$((" in data else {}
    most = _most(_MAX_SUBSTITUTIONS)
    while len(spans) <= most and i < n:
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
            # arithmetic: what is inside is read when it holds a substitution of its own. One that is never closed is too
            if data.startswith("$((", a) and (a + 2 not in closing or arithmetic_end(data, a, closing) > 0):
                i = a + 3
                continue
            depth, j = 1, a + 2
            while j < n and depth:
                depth += (data[j] == "(") - (data[j] == ")")
                j += 1
                if not depth and (end := _after_case(data, a + 2, j)) > 0:   # $(case x in x) ...: a pattern, not the end
                    if spans[-1:] != [(a + 2, j - 1)]:
                        spans.append((a + 2, j - 1))   # read to here as well: the stricter reading counts
                    depth, j = 1, end
            spans.append((a + 2, j - 1 if depth == 0 else j))
            i = j
        else:
            j = data.find("`", b + 1)
            spans.append((b + 1, n if j < 0 else j))
            i = n if j < 0 else j + 1
    return spans


_CASE_OPEN = re.compile(r"(?:(?<![^;&|(){\n])|\b(?:do|then|else|if|while|until|elif|time)[ \t]|[;&|(){\n][ \t])[ \t]{0,40}"
                        r"case[ \t][^;&|]{0,400}?[ \t\n]in(?=[\s(])")   # where a command starts: ``echo case x in`` is text
_CASE_CLOSED = re.compile(r"(?<![\w./$-])esac\b")


def _after_case(data: str, start: int, end: int) -> int:
    """Where to read on when the parenthesis before ``end`` closes a pattern of a ``case`` that began after ``start``, and not
    the substitution: after its ``esac``. -1 when no ``case`` is open there."""
    opened = [m.end() for m in _CASE_OPEN.finditer(data, start, end)]
    if not opened or _CASE_CLOSED.search(data, opened[-1], end):
        return -1
    closed = _CASE_CLOSED.search(data, end)
    return closed.end() if closed else -1


def _strip_keywords(argv: list[str]) -> list[str]:
    """``argv`` without the reserved words at its front (``then``, ``do``, ``{``, ``!``...) and without ``function NAME``."""
    i = 0
    while i < len(argv):
        if argv[i] == "coproc" and argv[i + 2:i + 3] == ["{"]:   # coproc NAME { list; }: the group runs
            i += 2
        elif argv[i] == "for" and argv[i + 2:i + 3] == ["do"]:   # for NAME do: the loop over "$@", with no ``;`` before the do
            i += 3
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
        self.scopes = [Scopes()]   # of the list that is read, and of those around it

    def flush(self) -> None:
        argv = _strip_keywords(self.argv)
        self.scopes[-1].command(self.argv, self.stages)
        if argv or self.redirects:
            stage = _Stage(argv, self.redirects, self.piped, self.pipeline, fed=self.fed)
            self.scopes[-1].place(stage, self.argv)
            self.stages.append(stage)
            self.count += 1
        self.argv, self.redirects, self.piped, self.fed = list[str](), list[tuple[str, str]](), False, list[_Stage]()

    def word(self, token: str) -> None:
        if token in ("case", "esac") and not _strip_keywords(self.argv):
            self.cases[-1] = max(0, self.cases[-1] + (1 if token == "case" else -1))
        self.argv.append(token)

    def operator(self, token: str, redirect: str = "") -> None:
        self.comment = False
        empty = not self.argv and not self.redirects
        if token in ("<(", ">("):
            before = _strip_keywords(self.argv)
            self.scopes[-1].command(self.argv[:len(self.argv) - len(before)], self.stages)   # ``if diff <(a) b``: the ``if``
            self.scopes.append(Scopes(self.scopes[-1].numbers))
            if redirect:
                self.redirects = [*self.redirects, *_redirect(redirect, _FD_WORD)]
            elif before:
                before = [*before, _FD_WORD]
            self.opened.append((self.stages, before, self.redirects, self.piped, self.pipeline, self.fed))
            self.fresh += _most(_MAX_STAGES) + 1   # its pipelines are numbered apart from every other
            self.count += 1                 # so that a text of nothing but open substitutions still ends at the limit
            self.stages, self.argv, self.redirects = list[_Stage](), list[str](), list[tuple[str, str]]()
            self.piped, self.pipeline, self.fed = False, self.fresh, list[_Stage]()
            self.cases.append(0)
            return
        closes = token == ")" and bool(self.opened) and not self.cases[-1]   # in a case, ``)`` ends a pattern
        if closes and self.opened[-1] is not None:
            self.flush()
            self.scopes.pop().finish(self.stages, apart=True)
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
        self.scopes[-1].operator(token, self.stages, empty)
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
                self.scopes.pop().finish(stages, apart=True)
                self.inside.extend(stages)
                stages, argv, redirects, piped, pipeline, fed = frame
                if argv or redirects:
                    stages.append(_Stage(argv, redirects, piped, pipeline, fed=fed))
        self.scopes.pop().finish(stages)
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
    given = text = text[:_most(_MAX)]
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
    most_words, most_commands = _most(_MAX_TOKENS), _most(_MAX_STAGES)
    if len(raw) > most_words:
        notes.append(f"more than {most_words} words")
    pieces: list[str] = []
    for token in raw[:most_words]:
        if len(token) > 1 and set(token) <= _PUNCT:
            pieces.extend(_SPLIT_OPS.findall(token))
        else:
            pieces.append(token)
    build = _StageBuilder()
    i = 0
    while i < len(pieces) and build.count < most_commands:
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
        notes.append(f"more than {most_commands} commands")
    # a stage "piped" only when a pipe, not another operator, came right before it
    return stages
