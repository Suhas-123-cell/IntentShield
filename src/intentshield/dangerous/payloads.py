"""The words of a command line whose text another program runs (``bash -c '...'``), noted while the line is read."""
from __future__ import annotations

import shlex
from bisect import bisect_right
from collections import Counter
from contextvars import ContextVar
from typing import NamedTuple

from .core import _MAX, _most
from .normalise import (
    _KEPT_CONTINUATION,
    _PUNCT,
    _decode_ansi_words,
    _line_numbers,
    _mark_words,
    _restore_continuations,
    _stage_text,
    _unescape_in_double_quotes,
    _unsemi,
)
from .quotes import _double_quote_end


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


def text_of(word: str) -> str:
    """The same text, for a program that is no shell: what a shell would read in ``word`` is still to be read (``payload`` notes
    the word as read, and ``blank_read_payloads`` then takes it out)."""
    payloads = PAYLOADS.get()
    found = payloads.get(word) if payloads else None
    return word if found is None else found.given


def blank_read_payloads(text: str, data: str, read: list[tuple[int, str, str]]) -> str:
    """``data`` (``text`` with data masked, same length) with the single-quoted parts of each word of ``text`` whose text a shell
    was given (``read``, from :func:`payload`) blanked: the shell that runs the word reads what is in it, with its
    here-documents and its own quotes, and the shell that runs ``text`` expands nothing there."""
    if not read or len(data) != len(text):
        return data
    buf = list(data)
    for at, word, source in read:
        if source != text[:_most(_MAX)] or text[at:at + len(word)] != word:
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
