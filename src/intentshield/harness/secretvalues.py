"""Values read from files that hold secrets (``.env``, ``~/.aws/credentials``, ``.netrc``, a key file), remembered for the
session so that a later call which carries one out is asked about. A password has no format to know it by, unlike a provider's
token (``credentials``). What is remembered here is a salted hash and a length, not the value."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote, unquote_plus

from intentshield.mcp_inspect import leaf_text

MIN_LENGTH, MAX_LENGTH = 8, 200
_MAX_VALUES = 200          # values remembered from one result
_MAX_TEXT = 200_000        # characters of an outgoing call that are compared; a longer one is asked about
_MAX_HASHES = 3_000_000    # comparisons of one call, so that a long argument cannot stall the hook: past it, an ask
_MAX_LOGGED = 4_000        # characters of a call's text that are masked for the decision log, which keeps far fewer

# A file name is matched whole, one word of the text at a time, so that a long command line is read in one pass.
_FILE_WORD = re.compile(r"[\w.-]+")
_MAX_FILE_NAME = 255
_SECRET_FILE = re.compile(
    r"\.env(?:\.[\w-]+)*|[\w-]+\.env(?:\.local)?|\.netrc|_netrc|\.pgpass|credentials(?:\.[\w-]+)?|"
    r"secrets?\.[\w-]+|id_(?:rsa|dsa|ecdsa|ed25519)|[\w.-]+\.pem", re.I)
# Templates, public keys, source code that is named like one (``credentials.py``) and ``process.env`` hold no secret values.
_NOT_REAL = re.compile(
    r".*\.(?:example|sample|template|dist|pub|pyi?|[cm]?[jt]sx?|go|rs|java|kt|rb|php|cs|c|h|cpp|swift|md|html|css|vue|svelte|"
    r"scala|dart|exs?|lua|rst)|"
    r"(?:process|meta|deno|bun|os)\.env", re.I)
# The name at the start of a ``NAME=value`` or ``name: value`` line. The value is the rest of the line, taken without a pattern:
# one that looks for the end of the value and the blanks after it takes time that grows with the square of the blanks.
_NAME = re.compile(r"""[ \t]*(?:\d+[\t→][ \t]*)?(?:export[ \t]+)?["']?([A-Za-z_][\w.-]{0,80})["']?[ \t]*[=:]""")
# What grep, rg and diff put before a line: ``.env:``, ``3:``, ``.env:3:``, ``3-`` and ``.env-3-`` (lines of context), ``+``.
_LINE_PREFIX = re.compile(r"[+\-<>]?[ \t]?(?:[^:\n]{1,255}?-\d{1,7}-|(?:[^:\n]{1,255}:)?(?:\d{1,7}[:-])?)")
_MAX_VALUE_TEXT = 400
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_SECRET_WORD = re.compile(r"(?:\w*(?:password|passwd|passphrase|passcode|secret|token|apikey|accesskey|secretkey|privatekey|"
                          r"credential)|(?:db|root|admin|user|pg|redis|smtp|mail|ftp)?(?:pass|pwd)|cred)s?")
# Words that name a secret only when the value is no plain phrase (``SMTP_AUTH=plain-login`` is one).
_MAYBE_SECRET = frozenset({"key", "keys", "auth", "salt", "dsn"})
# ``key`` is one only after a word like these; ``CACHE_KEY`` and ``PRIMARY_KEY`` name no secret.
_KEY_KINDS = frozenset("access account admin api app application auth client consumer decryption encryption hmac jwt license "
                       "master private secret server service session shared sign signing ssh webhook".split())
# A name that ends in one of these and names no secret is set to a random-looking identifier, not to a secret.
_IDENTIFIERS = frozenset("address build checksum commit contract digest id image release revision sha tag uuid version".split())
_PHRASE = re.compile(r"[a-z]+(?:[-_. /][a-z]+)+", re.I)
# After the secret's word these say that the value is a setting about it (``AUTH_PROVIDER``, ``PASSWORD_MIN_LENGTH``).
_SETTING = frozenset(
    "algorithm alg audience backend bits budget callback charset column count days dir directory disable disabled domain "
    "driver duration email enable enabled encoding endpoint env environment expiration expire expires expiry field file "
    "filename flow format header headers hint host hostname hours id interval issuer kind label layout len length lifetime "
    "limit limits manager max method min minutes mode name path policy port prefix provider realm redirect region required "
    "role rotation rules scope scopes seconds server service size storage store strategy suffix timeout ttl type uri url "
    "usage user username version".split())
_PRIVATE_KEY = "PRIVATE KEY-----"
_URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/:@'\"]{0,100}:([^\s/@'\"]{4,200})@", re.I)
_NETRC = re.compile(r"\bpassword[ \t]+(\S{4,200})")
_PGPASS = re.compile(r"^[^\s:#]+:(?:\d+|\*):[^\s:]+:[^\s:]+:(\S{4,200})[ \t]*$", re.M)
_PEM_LINE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}[ \t]*\r?$", re.M)
# Not worth remembering: a number, one word of ordinary length, a variable, a placeholder.
_PLAIN = re.compile(r"\d+(?:\.\d+)*|[a-z]{1,15}|\$\{?\w+\}?|<[^>]*>|\*+", re.I)


# The parts of a command line that name a file without showing what is in it: a listing, a change of mode, a file left out or
# handed to another program.
_COMMAND_END = re.compile(r"[|;&\n]")
_NOT_SHOWN = re.compile(r"\s*(?:\w+=\S*\s+)*(?:sudo\s+)?(?:ls|stat|test|\[|rm|chmod|chown|touch|file|wc|du|"
                        r"git\s+(?:add|status|ls-files|check-ignore|rm|commit|restore|checkout|log(?![^\n]*\s(?:-p|-u|--patch)\b)))\s")
_PASSED_ON = re.compile(r"--(?:exclude|exclude-from|env-file|ignore)(?:=|\s+)\S+|!\S+")


_NAMES_USED = re.compile(r"\bxargs\b|\$\(|`|\s-exec")  # what a listing prints may be read by another program


def command_shows_secrets(command: str) -> bool:
    """A part of the shell command ``command`` names a file that holds secrets, and may print it."""
    parts = [command] if _NAMES_USED.search(command) else [
        part for part in _COMMAND_END.split(command) if not _NOT_SHOWN.match(part)]
    return any(names_secret_file(_PASSED_ON.sub(" ", part)) for part in parts)


def names_secret_file(text: str) -> bool:
    """``text`` (a path, or a command line) names a file that holds secrets."""
    return any(len(word) <= _MAX_FILE_NAME and _SECRET_FILE.fullmatch(word) is not None and not _NOT_REAL.fullmatch(word)
               for word in (m[0].rstrip(".") for m in _FILE_WORD.finditer(text)))


def _random_looking(name: str, value: str) -> bool:
    """One run of ten or more letters and digits that change places three times: a key, not a name like ``acme-service2024x``."""
    words = [word.lower() for word in _WORD.findall(name)]
    if words and words[-1] in _IDENTIFIERS and not any(_SECRET_WORD.fullmatch(word) or word == "key" for word in words):
        return False
    if re.search(r"\s", value) or "://" in value or value.startswith(("/", "~", "./")):
        return False
    return any(len(run) >= 10 and len(re.findall(r"[0-9]+|[A-Za-z]+", run)) >= 4 for run in re.findall(r"[A-Za-z0-9]+", value))


def _names_a_secret(name: str, value: str) -> bool:
    """What ``name`` is set to is a secret by the words of the name: ``DB_PASSWORD``, not ``MONKEY_MODE`` or ``TOKEN_EXPIRY``."""
    words = [word.lower() for word in _WORD.findall(name)]
    if "public" in words or "publishable" in words or value.startswith(("/", "~", "./")):
        return False
    sure = [i for i, word in enumerate(words) if _SECRET_WORD.fullmatch(word)]
    maybe = [i for i, word in enumerate(words) if word in _MAYBE_SECRET and (
        word not in ("key", "keys") or i > 0 and words[i - 1] in _KEY_KINDS)]
    if not sure and (not maybe or _PHRASE.fullmatch(value)):
        return False
    return not _SETTING.intersection(words[max(sure + maybe) + 1:])


def _assigned(line: str) -> tuple[str, str] | None:
    """(name, value) of a ``NAME=value`` or ``name: value`` line, the value without quotes, a comment or a last comma."""
    match = _NAME.match(line)
    if match is None:
        return None
    value = line[match.end():].strip().removesuffix(",").rstrip()
    if value[:1] in ('"', "'") and (end := value.find(value[0], 1)) > 0:
        value = value[1:end]
    elif comment := re.search(r"[ \t]#", value):
        value = value[:comment.start()].rstrip()
    return (match[1], value) if 0 < len(value) <= _MAX_VALUE_TEXT else None


def holds_private_key(output: Any) -> bool:
    """A private key is in ``output``, whatever file it came from (``server.key``, ``AuthKey_X.p8``)."""
    return _PRIVATE_KEY in leaf_text(output)


def secret_values(output: Any, key_only: bool = False) -> set[str]:
    """The values in the text of a secret-bearing file that are worth knowing again: what a secret's name is set to, what
    looks random, a password inside a URL, in ``.netrc`` or ``.pgpass``, and the lines of a key. ``key_only``: the file is known
    only by the private key in it, so nothing else of it is taken."""
    text = leaf_text(output)[:400_000]
    if key_only:
        return {line.strip() for line in _PEM_LINE.findall(text[max(text.find(_PRIVATE_KEY), 0):])[:_MAX_VALUES]}
    found: list[str] = []
    lines = text.split("\n")
    # read as it stands and without a prefix of grep's, since "password:a=b" may be either: what both readings find is kept
    bare = (line[match.end():] for line in lines if (match := _LINE_PREFIX.match(line[:300])) and match.end())
    for name, value in filter(None, map(_assigned, (*lines, *bare))):
        if "://" in value:
            continue  # its password, if any, is taken below
        if _names_a_secret(name, value) or _random_looking(name, value):
            found.append(value)
    for pattern in (_URL_PASSWORD, _NETRC, _PGPASS):
        found += pattern.findall(text)
    found += [line.strip() for line in _PEM_LINE.findall(text)]
    kept = [v for v in found if MIN_LENGTH <= len(v) <= MAX_LENGTH and not _PLAIN.fullmatch(v)]
    return set(kept[:_MAX_VALUES])


def with_lower_case(values: Iterable[str]) -> set[str]:
    """Each value and its lower-case form: a reason quotes the values it traces in lower case, and the log masks those too."""
    return {form for value in values for form in (value, value.lower()) if len(form) == len(value)}


def digest(salt: str, value: str) -> str:
    return hashlib.sha256(f"{salt}\0{value}".encode("utf-8", "surrogatepass")).hexdigest()


def _decoded(text: str) -> Iterable[str]:
    for token in re.findall(r"[A-Za-z0-9+/_-]{11,}={0,2}", text):
        body = token.rstrip("=")
        try:
            raw = base64.b64decode(body.translate(str.maketrans("-_", "+/")) + "=" * (-len(body) % 4), validate=True)
            yield raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue


def _known_at(text: str, salt: str, by_length: dict[int, set[str]], budget: int) -> Iterable[tuple[int, int]]:
    """Where in ``text`` a remembered value stands, as (start, end). A value is most often a word of its own, so the starts of
    words are compared first and what is left of ``budget`` goes to the other places."""
    words = [i for i in range(len(text)) if i == 0 or not text[i - 1].isalnum()]
    inside = [i for i in range(1, len(text)) if text[i - 1].isalnum()]
    for starts in (words, inside):
        for length, digests in by_length.items():
            for start in starts:
                if start + length > len(text):
                    break
                if budget <= 0:
                    return
                budget -= 1
                if digest(salt, text[start:start + length]) in digests:
                    yield start, start + length


def _by_length(known: set[tuple[str, int]]) -> dict[int, set[str]]:
    lengths: dict[int, set[str]] = {}
    for found, length in known:
        lengths.setdefault(length, set()).add(found)
    return lengths


def hidden(text: str, salt: str, known: set[tuple[str, int]]) -> str:
    """``text`` for the decision log, with each remembered value masked; a fixed note when it holds one in another form."""
    if len(text) > _MAX_LOGGED:  # a value that the cut splits is not recognised, so the end that may hold half of one goes too
        text = text[:_MAX_LOGGED]
        text, rest = text[:-MAX_LENGTH], text
    else:
        rest = text
    out, last = [], 0
    for start, end in sorted(_known_at(rest, salt, _by_length(known), _MAX_HASHES)):
        if end > last and start < len(text):
            out += [text[last:start], "[masked]"] if start >= last else []
            last = end
    shown = "".join(out) + text[last:]
    return "[not kept: it holds a value read from a file with secrets]" if carries(shown, salt, known) else shown


def carries(value: Any, salt: str, known: set[tuple[str, int]]) -> str:
    """"value" when a remembered value is in ``value`` (as written, percent-encoded or in base64), "unread" when ``value`` is too
    long to compare whole, else ""."""
    whole = value if isinstance(value, str) else leaf_text(value)
    text = whole[:_MAX_TEXT]
    lengths = _by_length(known)
    left = _MAX_HASHES
    for reading in dict.fromkeys((text, unquote(text), unquote_plus(text), "\n".join(_decoded(text)))):
        if any(True for _ in _known_at(reading, salt, lengths, max(left, 0))):
            return "value"
        left -= len(reading) * len(lengths)
    return "unread" if left < 0 or len(whole) > _MAX_TEXT else ""
