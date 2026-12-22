"""Where a quoted string, a ``$(...)`` and a ``${...}`` end, as bash reads them."""
from __future__ import annotations

from contextvars import ContextVar


def _escaped(data: str, at: int) -> bool:
    """True when the character at ``at`` has an odd number of backslashes before it: the shell reads it as text."""
    k = at
    while k and data[k - 1] == "\\":
        k -= 1
    return (at - k) % 2 == 1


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
