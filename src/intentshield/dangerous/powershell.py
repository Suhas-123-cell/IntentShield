"""The PowerShell cmdlets that correspond to rules, read as the POSIX commands they mean."""
from __future__ import annotations

import base64

from . import cmdlets
from .core import _MAX, _MAX_STAGES

# --- PowerShell ------------------------------------------------------------------------------------------------
# The PowerShell tool gets the POSIX reading (native programs such as git, curl.exe or dd are read as they are) and, besides it,
# this reading of the cmdlets, aliases and .NET file calls that correspond to rules above. Each is rewritten as the equivalent
# POSIX command (``cmdlets``) and read by the same rules. Scripts, the registry and the other cmdlets are not read.
_PS_WORD_BREAK = frozenset("(){}@,")


def _ps_words(text: str) -> list[tuple[list[str], str]]:
    """``text`` as PowerShell reads it, in statements of words with the separator that ends each (``|``, ``;``, ``&&``): quotes
    and the
    backtick escape are read, and parentheses, braces, ``@`` and commas end a word."""
    out: list[tuple[list[str], str]] = []
    words: list[str] = []
    cur: list[str] = []
    quote = ""
    started = False
    i, n = 0, min(len(text), _MAX)

    def end_word() -> None:
        nonlocal started
        if started:
            words.append("".join(cur))
        cur.clear()
        started = False

    def end_statement(sep: str) -> None:
        nonlocal words
        end_word()
        if words:
            out.append((words, sep))
        words = []

    while i < n and len(out) < _MAX_STAGES:
        c = text[i]
        if quote == "'":
            if c == "'" and text[i + 1:i + 2] == "'":
                cur.append("'")
                i += 1
            elif c == "'":
                quote = ""
            else:
                cur.append(c)
        elif quote == '"':
            if c == "`" and i + 1 < n:
                cur.append(text[i + 1])
                i += 1
            elif c == '"' and text[i + 1:i + 2] == '"':
                cur.append('"')
                i += 1
            elif c == '"':
                quote = ""
            else:
                cur.append(c)
        elif c in "'\"":
            quote, started = c, True
        elif c == "`" and i + 1 < n:
            cur.append(text[i + 1])
            started = True
            i += 1
        elif c in "|;&\n":
            sep = text[i:i + 2] if text[i:i + 2] in ("||", "&&") else c
            end_statement(sep.strip() or ";")
            i += len(sep) - 1
        elif c == "{" and cur and cur[-1] == "$" and 0 < (close := text.find("}", i, min(n, i + 80))):
            cur.append(text[i:close + 1])   # ``${env:USERPROFILE}`` is one variable, not a brace that ends a word
            i = close
        elif c.isspace() or c in _PS_WORD_BREAK:
            end_word()
        else:
            cur.append(c)
            started = True
        i += 1
    end_statement(";")
    return out


def _ps_posix(text: str) -> str:
    """The POSIX command lines that mean what the PowerShell cmdlets of ``text`` mean, joined with ``;`` and the pipes of the
    original; ``""`` when no statement is one of the cmdlets read here."""
    out: list[str] = []
    chain: list[list[str]] = []
    pipe = cmdlets.Pipe()
    for words, sep in _ps_words(text):
        chain.append([cmdlets.bare(w) for w in words])
        found = cmdlets.lines(words, pipe)
        out += [line + ";" for line in found[:-1]] + [line + (" |" if sep == "|" else ";") for line in found[-1:]]
        pipe.piped = sep == "|"
        if sep != "|":
            if line := cmdlets.fetched_and_run(chain, text):
                out.append(line + ";")
            chain, pipe.listed, pipe.url = [], [], ""
    return " ".join(out).rstrip(";| ")


_POWERSHELLS = frozenset({"pwsh", "powershell", "pwsh-preview"})


def _ps_command_text(argv: list[str]) -> str:
    """The text ``pwsh -Command ...`` or ``-EncodedCommand ...`` runs."""
    for i, a in enumerate(argv[1:], 1):
        low = a.lower()
        if low.startswith("/") and len(low) > 1:   # powershell.exe also takes /c, /e and /enc
            low = "-" + low[1:]
        if low in ("-c", "-command") or (len(low) > 2 and "-command".startswith(low)):
            return " ".join(argv[i + 1:])
        # -e and -ec are aliases of -EncodedCommand; -ex is -ExecutionPolicy and is not a prefix of it
        if (low == "-ec" or (low.startswith("-e") and "-encodedcommand".startswith(low))) and i + 1 < len(argv):
            try:
                return base64.b64decode(argv[i + 1], validate=False)[:_MAX * 2].decode("utf-16-le", "ignore")
            except ValueError:
                return ""
    return ""
