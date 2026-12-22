"""Programs that turn data into other text (``base64 -d``, ``xxd -r -p``, ``rev``, ``printf`` with hex escapes), read from their
words: whether the program decodes, and what it prints when its input is written in the command."""
from __future__ import annotations

import base64
import re

_CODED_ESCAPE = re.compile(r"\\(?:x[0-9A-Fa-f]{1,2}|[0-7]{1,3}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8})")
_ESCAPE = re.compile(r"\\(?:x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|0[0-7]{0,3}|[1-7][0-7]{0,2}|.)", re.S)
_PLAIN = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b"}
_PYTHONS = frozenset({"python", "python3"})
_ECHO_FLAGS = frozenset({"-n", "-e", "-E", "-ne", "-en"})


def _unescape(match: re.Match[str]) -> str:
    body = match[0][1:]
    try:
        if body[0] in "xuU" and len(body) > 1:
            return chr(int(body[1:], 16))
        if body[0] in "01234567":
            return chr(int(body, 8))
    except (ValueError, OverflowError):
        return match[0]
    return _PLAIN.get(body, match[0])


def printed_text(name: str, args: list[str]) -> str | None:
    """What ``echo`` or ``printf`` prints, from its words; None for another program or ``printf -v``."""
    if name == "echo":
        words = list(args)
        while words and words[0] in _ECHO_FLAGS:
            words = words[1:]
        return " ".join(words)
    if name != "printf":
        return None
    words = args[1:] if args[:1] == ["--"] else list(args)
    if words[:1] == ["-v"]:
        return None
    if words and "%" in words[0] and len(words) > 1:
        words = words[1:]
    return " ".join(words)


def has_coded_escapes(name: str, args: list[str]) -> bool:
    """``printf`` or ``echo -e`` whose words spell characters by their numbers (``\\x72\\x6d``)."""
    if name != "printf" and not (name == "echo" and any(a in ("-e", "-ne", "-en") for a in args[:2])):
        return False
    return any(_CODED_ESCAPE.search(a) for a in args)


def unescaped(text: str) -> str:
    return _ESCAPE.sub(_unescape, text)


def decoder(name: str, args: list[str]) -> str | None:
    """The kind of decoding the program does (``base64``, ``base32``, ``hex``, ``rev``, ``opaque``), or None when it does none."""
    if name in _PYTHONS and args[:2] == ["-m", "base64"]:
        return "base64" if any(re.fullmatch(r"-[a-z]*[du][a-z]*", a) for a in args[2:]) else None
    short = [a for a in args if a.startswith("-") and not a.startswith("--")]
    if name in ("base64", "gbase64", "base32", "gbase32"):
        decodes = any(re.fullmatch(r"-[diw0]*[dD][diw0]*", a) for a in short) \
            or any(len(a) > 2 and "--decode".startswith(a) for a in args)
        return ("base32" if "32" in name else "base64") if decodes else None
    if name == "openssl" and "-d" in args and args[:1] in (["base64"], ["enc"]):
        return "base64" if args[0] == "base64" or "-base64" in args or "-a" in args and len(args) == 3 else "opaque"
    if name == "xxd":
        return "hex" if any(a == "-revert" or re.fullmatch(r"-[a-z]*r[a-z]*", a) for a in short) else None
    return "rev" if name == "rev" else None


def reads_a_file(kind: str, name: str, args: list[str]) -> bool:
    """The decoder is given a file to read, so its input is not what is piped or written to it."""
    if name == "openssl":
        return "-in" in args
    skip = False
    for a in args[2:] if name in _PYTHONS else args:   # after ``-m base64``
        if skip:
            skip = False
        elif a in ("-w", "--wrap", "-b", "--break", "-o", "--output", "-s", "-l", "-c", "-g"):
            skip = True
        elif a != "-" and not a.startswith("-"):
            return True
        elif a.startswith("--input"):
            return True
    return False


def decode(kind: str, args: list[str], data: str) -> str | None:
    """``data`` decoded, or None when it does not decode to text."""
    try:
        if kind == "rev":
            return "\n".join(line[::-1] for line in data.split("\n"))
        packed = "".join(data.split())
        if kind == "hex":
            if not any(a == "-ps" or re.fullmatch(r"-[a-z]*p[a-z]*", a) for a in args):
                return None
            raw = bytes.fromhex(packed)
        elif kind == "base64":
            raw = base64.b64decode(packed + "=" * (-len(packed) % 4), validate=True)
        elif kind == "base32":
            raw = base64.b32decode(packed + "=" * (-len(packed) % 8))
        else:
            return None
        return raw.decode("utf-8").replace("\x00", "")
    except ValueError:
        return None
