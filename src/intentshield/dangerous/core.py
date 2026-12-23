"""The limits, the verdict a rule gives (``Hit``) and the parsed stage of a command that the other modules share."""
from __future__ import annotations

import contextlib
import functools
import re
from collections.abc import Generator, Iterable
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import PurePosixPath

_MAX = 50_000        # characters of one command or file read here
_MAX_STAGES = 400    # simple commands examined
_MAX_TOKENS = 20_000  # words examined
_MAX_DEPTH = 3      # nested bash -c / eval / $(...)
_MAX_WORDS = 400    # words of one command after its brace lists are expanded
_MAX_SUBSTITUTIONS = 200   # command substitutions read in one command (more is asked about)
_WRITTEN_OUT = 8     # times as much is read of a line that was written out (see ``calls``): one call in it is many commands
_TIMES: ContextVar[int] = ContextVar("intentshield_times", default=1)


def _most(limit: int) -> int:
    """``limit`` for the line that is read now: ``_MAX`` and the numbers of commands, words and substitutions."""
    return limit * _TIMES.get()


_TOO_DEEP = "nested more than three levels deep (bash -c, eval, $(...)), too deep to read in full."

_PATH_CAP = 1000      # characters of one path read by the file rules, after repeated slashes are collapsed
_PATH_CAP_WHY = f"a path longer than {_PATH_CAP} characters, too long to check"

DENY, ASK = "deny", "ask"

# The working directory of the call being read, for the rules that need to open a file a relative path names (set by
# ``assess_shell`` and ``assess_file``; empty means the process's own).
_WORKDIR: ContextVar[str] = ContextVar("intentshield_workdir", default="")

# The directory of the hook's database when it is not ``~/.intentshield``: the allow list, the user's rules and the decision
# log are next to it, and are protected as they are there (set by ``harness.events.handle``).
_STATE_DIR: ContextVar[str] = ContextVar("intentshield_state_dir", default="")


@contextlib.contextmanager
def state_dir(path: str) -> Generator[None, None, None]:
    """The verdicts asked for in this block protect IntentShield's own files in ``path``. "": there are none there."""
    token = _STATE_DIR.set(path)
    try:
        yield
    finally:
        _STATE_DIR.reset(token)


@dataclass
class _CallPaths:
    """The home directories the event names, and what the path rules worked out with them while the call is read: a line may hold
    one path thousands of times."""
    named: tuple[str, ...]
    found: tuple[str, ...] | None = None
    normal: dict[str, str] = field(default_factory=dict)
    levels: dict[str, tuple[str, str] | None] = field(default_factory=dict)
    guards: dict[tuple[object, ...], object] = field(default_factory=dict)   # the answers of selfguard's rules for a path


_CALL_PATHS: ContextVar[_CallPaths | None] = ContextVar("intentshield_call_paths", default=None)


def _is_opt(arg: str, *names: str) -> bool:
    """True when ``arg`` spells one of the long options ``names`` whole or cut short, as getopt_long and git's option parser
    accept it (``--recursive``, ``--rec``, ``--rec=x``): ``--`` and at least one more character. A cut that two options share is
    an error in the real program, so reading it as the option only makes the guard ask about a command that would not run."""
    if len(arg) < 3 or not arg.startswith("--"):
        return False
    head = arg.partition("=")[0]
    return any(name.startswith(head) for name in names)


def _canon(arg: str, names: tuple[str, ...]) -> str:
    """``arg`` as the full spelling of the long option of ``names`` it abbreviates (the value after ``=`` kept), else as it is."""
    if len(arg) >= 3 and arg.startswith("--"):
        head, eq, value = arg.partition("=")
        if head not in names:
            for name in names:
                if name.startswith(head):
                    return name + eq + value
    return arg


_LONG_WORD = re.compile(r"\S{121,}")


@dataclass
class Hit:
    decision: str
    reason: str
    trigger: str = ""   # the path or text a user may have asked for, to soften a deny to an ask
    escalate: bool = False  # an ask that is a deny where the text is written to a file that runs later, unseen
    limit: str = ""  # set on an ask raised because the command passes a limit of the reader (what could not be read, in words)
    firm: bool = False  # an ask the allow list never relaxes: a deny the prompt softened, or one about the guard's own files
    grave: bool = False  # an ask (of the infrastructure rules) that ``--review never``, with no one to ask, turns into a deny
    rule: str = field(default="", compare=False)   # the id of the group of rules that made it, one of ``RULE_IDS``

    def __post_init__(self) -> None:
        if len(self.reason) > 400:  # a reason that quotes a padded path stays readable
            self.reason = _LONG_WORD.sub(lambda m: m[0][:60] + "..." + m[0][-30:], self.reason)
        if len(self.limit) > 400:
            self.limit = _LONG_WORD.sub(lambda m: m[0][:60] + "..." + m[0][-30:], self.limit)


# The groups of rules, as ``intentshield check`` names them, and what each is about.
RULE_IDS = {
    "files.delete": "removes, empties or moves away files or folders",
    "files.mode": "changes who may read, write or own files",
    "files.link": "makes a link into a protected folder",
    "files.write": "writes a file that runs or configures later sessions",
    "disk": "writes to a disk or formats one",
    "git": "discards work or rewrites shared history in a repository",
    "infra": "changes infrastructure, a database, a cluster or a published package",
    "secrets.read": "reads or prints a key, a password store or a file that holds secrets",
    "send": "sends data to another machine",
    "remote-code": "runs code that was downloaded or decoded, unread",
    "machine": "acts on the machine as a whole: its power, its processes, its firewall or where it takes packages from",
    "shell.text": "a fork bomb, a reverse shell or a raw socket",
    "guard": "changes or reads IntentShield's own files, settings or commands",
    "unread": "could not be read in full",
    "session": "sends a value or reaches an address that the session's history, not the user, brought up",
}


def _tag(rule: str, hits: Iterable[Hit | None]) -> list[Hit]:
    """The hits, each with the id of its group unless a rule further in gave it one."""
    found = [hit for hit in hits if hit is not None]
    for hit in found:
        hit.rule = hit.rule or rule
    return found


def _limit_hit(why: str, trigger: str = "") -> Hit:
    """An ask raised because the command passes a limit of the reader: the part past it was not read. With ``--review never``
    there is no one to ask, so the hook refuses it."""
    return Hit(ASK, why, trigger, limit=why, rule="unread")


# The limits met while one call is read, for the places that return a path's verdict as a pair, not a ``Hit`` (the path rules).
_CAPS: ContextVar[list[str] | None] = ContextVar("intentshield_caps", default=None)


def _note_cap(why: str) -> None:
    caps = _CAPS.get()
    if caps is not None:
        caps.append(why)


# Set while one call is read, and filled when a rule about the guard's own files, programs or settings fires on any part of it:
# the verdict is then one the user's allow list does not relax (``Hit.firm``), whichever ask was chosen to speak for the call.
_OWN: ContextVar[list[bool] | None] = ContextVar("intentshield_own_surface", default=None)


def _note_own() -> None:
    own = _OWN.get()
    if own is not None:
        own.append(True)


@dataclass
class _Stage:
    argv: list[str]
    redirects: list[tuple[str, str]] = field(default_factory=list)
    piped: bool = False      # its stdin is the previous stage's output
    pipeline: int = 0
    sudo: bool = False
    assigns: list[str] = field(default_factory=list)
    xargs: bool = False      # the program is run by xargs: its last arguments come from its stdin
    fed: list[_Stage] = field(default_factory=list)   # the last command of each ``<(...)`` among its words: it reads their output
    # Where it stands, as ``parsing`` notes it with ``scopes.Scopes``:
    inside: list[int] = field(default_factory=list)   # the subshells it runs in, the innermost first
    body: list[_Stage] = field(default_factory=list, repr=False, compare=False)   # of the function that it calls
    sure: bool = False       # it runs whatever the commands before it did
    chain: int = 0           # the same number for commands that ``&&`` joins, 0 after a ``||``


def _bin(word: str) -> str:
    """The name of a program without its path and version, in lower case."""
    return _short_bin(word) if len(word) <= 200 else _read_bin(word)


def _read_bin(word: str) -> str:
    if word == ".":   # the shell's ``source``
        return "."
    name = PurePosixPath(word).name.lower()
    return re.sub(r"^(python|perl|ruby|php)[\d.]+$", r"\1", name)


_short_bin = functools.lru_cache(maxsize=4096)(_read_bin)   # one line may ask it of the same few words a million times
