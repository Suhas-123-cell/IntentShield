"""A command line in one spelling: line continuations, ``$'...'``, comments and substitutions as the stages read them."""
from __future__ import annotations

import re
from contextvars import ContextVar

from intentshield.shell.heredocs import find_heredocs
from intentshield.shell.lexical import _step

from .core import _MAX_SUBSTITUTIONS, _most
from .quotes import NESTED_QUOTES, _brace_end, _double_quote_end, _escaped, _quotes_differ, _substitution_end

# --- parsing ---------------------------------------------------------------------------------------------------

_PUNCT = frozenset("|&;()<>")


def _line_numbers(text: str) -> list[int]:
    """Where each line of ``text`` starts."""
    starts, pos = [0], text.find("\n")
    while pos >= 0:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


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


def _closing(text: str) -> dict[int, int]:
    """Where the parenthesis opened at each index of ``text`` is closed, in one pass; one that stays open is left out."""
    ends: dict[int, int] = {}
    opened: list[int] = []
    for m in _PARENTHESIS.finditer(text):
        if m[0] == "(":
            opened.append(m.start())
        elif opened:
            ends[opened.pop()] = m.start()
    return ends


_PARENTHESIS = re.compile(r"[()]")


def arithmetic_end(text: str, i: int, closing: dict[int, int]) -> int:
    """The index after the ``))`` that closes the ``$((`` at ``i``, or -1 when it is no arithmetic expansion. Bash takes
    ``$((...))`` for arithmetic only when it ends in ``))`` and the parentheses between are balanced; ``$((cmd) | other)`` and
    ``$((a) && (b))`` are command substitutions, and their commands run. ``closing``: see ``_closing``, for the same text."""
    j = closing.get(i + 2, -1)
    return j + 2 if j > 0 and text.startswith("))", j) else -1


def _arithmetic_bodies(data: str, text: str) -> list[str]:
    """What stands inside each ``$((...))`` of ``data``, taken from ``text`` (the same text before its quoted data was masked).
    A shell computes it and runs nothing in it, but the rules read it as a command too, as they did when the parentheses ended
    the command: ``echo $((rm -rf ~))`` keeps its verdict, and ``$((n + 1))`` is a command no rule knows."""
    out: list[str] = []
    i, closing = data.find("$(("), _closing(data)
    while i >= 0 and len(out) < _most(_MAX_SUBSTITUTIONS):
        j = -1 if _escaped(data, i) else arithmetic_end(data, i, closing)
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
    closing = _closing(text) if "$((" in text else {}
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
            j = arithmetic_end(text, i, closing)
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
