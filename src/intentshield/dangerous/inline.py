"""Code given to an interpreter on the command line (``python3 -c``, ``node -e``) that runs text it has just downloaded.

``curl URL | sh`` is asked about; ``python3 -c "exec(urlopen(URL).read())"`` does the same in one program. The code is searched as
text, not parsed, so the rule asks and never denies."""
from __future__ import annotations

import re

from intentshield.shell.lexical import _NET_CALL

from .core import ASK, Hit
from .parsing import _INTERPRETERS

# An option that takes the program as a word, alone, joined to other letters or to the code.
_TAKES_CODE = re.compile(r"-[A-Za-z]{0,6}[ceErp]|--(?:eval|print|run)\b")
# ``exec`` and ``eval`` as functions of the language, not a method (``pattern.exec(text)``), a word in a string, or a call with
# one plain string, which runs what the command shows. Also the other ways JavaScript and Ruby run a string.
_RUNS_TEXT = re.compile(
    r"""(?<![\w.$'"-])(?:exec|eval)\s{0,4}\((?!\s{0,4}(?:'[^'\n]{0,300}'|"[^"\n]{0,300}")\s{0,4}[,)])"""
    r"""|\(\s{0,4}eval\s{0,4}\)|\bnew\s{1,4}Function\s{0,4}\(|\bvm\.(?:run|compile)\w{0,30}\s{0,4}\(|\binstance_eval\b""")
_RUNS_WORDS = re.compile(r"""(?<![\w.$'"-])eval\s{1,4}(?![\s{(])""")   # Perl and Ruby call it without parentheses
_FETCH = (r"(?:\burlopen|\bfile_get_contents|\bfetch|\bURI\.open|\b(?:requests|httpx|axios|https?|urllib3?|session|client)"
          r"\.(?:get|post|request))\s{0,4}\(")
# A shell command made of what a download returned: the fetch stands inside the call that starts the shell.
_STARTS_SHELL = re.compile(r"(?:\bos\.(?:system|popen)|\bsubprocess\.\w{2,20}|\bexecSync|\bchild_process\.\w{2,20}|"
                           r"(?<![\w.$'\"-])(?:system|shell_exec|passthru|popen))\s{0,4}\([^;\n]{0,200}?" + _FETCH)


def _downloads(code: str) -> bool:
    """The code calls a network library. PHP's ``file_get_contents`` counts only next to a URL: it reads local files too."""
    found = {m[0].lower() for m in _NET_CALL.finditer(code)}
    return bool(found - {"file_get_contents"}) or bool(found) and "://" in code


def fetched_code_hit(name: str, argv: list[str]) -> Hit | None:
    """An ask for an interpreter whose code on the command line downloads text and runs text."""
    if name not in _INTERPRETERS:
        return None
    # the option (the code may be joined to it) and the word after it; the library may be named elsewhere (``-MLWP::Simple``)
    code = "\n".join(w for k, a in enumerate(argv) if k and (_TAKES_CODE.match(a) or k == 1 and a == "eval")   # deno eval CODE
                     for w in argv[k:k + 2])
    runs = _RUNS_TEXT.search(code) or name in ("perl", "ruby") and _RUNS_WORDS.search(code)
    if not (runs and _downloads(" ".join(argv[1:])) or _STARTS_SHELL.search(code)):
        return None
    return Hit(ASK, f"this {name} code downloads text and runs text as code or as a command: code downloaded and run unread.")
