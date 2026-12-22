"""What the infrastructure rules share: which server a command line reaches, the words and options of a command, and the
two kinds of ask."""
from __future__ import annotations

from collections.abc import Generator, Iterable
from contextlib import contextmanager
from contextvars import ContextVar

from intentshield.shell.heredocs import find_heredocs

from . import parsing as _parsing
from .core import ASK, Hit, _bin

# Set by ``assess_shell`` for the call being read: whether these rules run at all.
ENABLED: ContextVar[bool] = ContextVar("intentshield_infra_rules", default=False)
# Set while a command that runs inside a pod or on another host is read (``kubectl exec``, ``ssh host``): the server it talks
# to is not this machine.
_IN_CLUSTER: ContextVar[bool] = ContextVar("intentshield_infra_in_cluster", default=False)
# The command line as the event gave it. The reader of command lines writes a newline as `` ; ``, inside quotes too; this text
# tells a newline in SQL from a semicolon the user wrote.
RAW: ContextVar[str] = ContextVar("intentshield_infra_raw", default="")


def setting() -> tuple[object, ...]:
    """What the infrastructure rules know about the shell that runs the text being read."""
    return ENABLED.get(), _IN_CLUSTER.get(), _LINE_HOSTS.get()


@contextmanager
def elsewhere() -> Generator[None, None, None]:
    """While the command of a remote shell is read (``ssh host 'psql ...'``): a database it names no server for is that host's."""
    token = _IN_CLUSTER.set(True)
    try:
        yield
    finally:
        _IN_CLUSTER.reset(token)
# The servers that the variables set on the command's own line name (``PGHOST=db.example.com psql ...``).
_LINE_HOSTS: ContextVar[tuple[str, ...]] = ContextVar("intentshield_infra_line_hosts", default=())
# Variables a database client takes its server from. One that holds a service name or a file is not read: not shown to be local.
_HOST_VARIABLES = frozenset({"PGHOST", "PGHOSTADDR", "MYSQL_HOST", "REDISCLI_HOST", "CLICKHOUSE_HOST"})
_OPAQUE_VARIABLES = frozenset({"PGSERVICE", "PGSERVICEFILE", "MYSQL_DEFAULTS_FILE", "PGPASSFILE"})
SERVER_VARIABLES = _HOST_VARIABLES | _OPAQUE_VARIABLES   # carried from an ``export`` earlier in the command line


def _line_hosts(assigns: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    for assign in assigns:
        name, _, value = assign.partition("=")
        if name in _HOST_VARIABLES:
            out.append(value.strip("'\""))
        elif name in _OPAQUE_VARIABLES:
            out.append("$" + name)
    return tuple(out)


@contextmanager
def line_variables(assigns: list[str]) -> Generator[None, None, None]:
    """While one command and what it starts is read: the servers its own variables name, added to those of the commands around
    it (``PGHOST=h bash -c 'psql ...'``, ``export PGHOST=h; psql <<SQL``)."""
    token = _LINE_HOSTS.set((*_LINE_HOSTS.get(), *_line_hosts(assigns)))
    try:
        yield
    finally:
        _LINE_HOSTS.reset(token)


# ``gcloud`` is left out: it is a program of this pack, and ``gcloud compute ssh --command`` is not read
REMOTE_SHELLS = frozenset({"ssh"}) | (_parsing.REMOTE_SHELLS - {"gcloud"})


def fed_to_remote_shell(text: str) -> bool:
    """A here-document of ``text`` is the input of a remote shell (``ssh host bash -s <<EOF``). The shell rules read its lines
    as commands of this line, so the whole line is then read as running on another host. The remote shell must stand in the
    command that the ``<<`` belongs to: after the last ``;``, ``&&``, ``||`` or ``|`` before it."""
    if "<<" not in text:
        return False
    for start, end in {(doc.line_start, doc.body_start) for doc in find_heredocs(text)}:
        remote = False
        for word in text[start:end].split():
            if word in (";", "&&", "||", "|", "&") or word.endswith(";"):
                remote = False
            elif "<<" in word:
                if remote:
                    return True
            elif _bin(word.lstrip("({")) in REMOTE_SHELLS:
                remote = True
    return False


def _ask(reason: str) -> Hit:
    return Hit(ASK, reason)


def _grave(reason: str) -> Hit:
    return Hit(ASK, reason, firm=True, grave=True)


# --- the words of a command ---------------------------------------------------------------------------------------------------

def _flag(args: Iterable[str], *names: str) -> bool:
    """One of the options ``names`` is given, alone or as ``name=value``."""
    return any(a == n or a.startswith(n + "=") for a in args for n in names)


def _letter(args: Iterable[str], letters: str) -> bool:
    """A one-letter option of ``letters`` is given, alone or in a cluster (``-af``)."""
    return any(len(a) > 1 and a[0] == "-" and a[1:].isalpha() and any(c in a[1:] for c in letters) for a in args)


def _words(args: list[str], valued: frozenset[str] = frozenset()) -> list[str]:
    """The words of ``args`` that are no option and no value of an option of ``valued``."""
    out: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-") and a != "-":
            skip = a in valued
        else:
            out.append(a)
    return out


def _values_at(args: list[str], names: tuple[str, ...], valued: str | None = None) -> list[tuple[int, str]]:
    """(the index of the word that holds it, the value) for each value given to the options ``names``: ``-c X``, ``--command X``,
    ``--command=X``, ``-cX``, and a long option cut short, which these programs accept (``--comm X``, ``--ho=H``). With
    ``valued`` (the one-letter options of the program that take a value) a cluster is read too: ``-tAc X``, ``-ihHOST``."""
    out: list[tuple[int, str]] = []
    long = [n for n in names if n.startswith("--")]
    short = {n[1] for n in names if len(n) == 2 and n[1] != "-"}
    for k, a in enumerate(args):
        if a in names:
            out.extend((k + 1, v) for v in args[k + 1:k + 2])
        elif a.startswith("--"):
            option, equals, value = a.partition("=")
            if len(option) >= 4 and any(n.startswith(option) for n in long):
                out.extend([(k, value)] if equals else [(k + 1, v) for v in args[k + 1:k + 2]])
        elif a.startswith("-") and len(a) > 2:
            for j in range(1, len(a) if valued is not None else 2):
                if a[j] in short:
                    rest = a[j + 1:]
                    out.extend([(k, rest.removeprefix("="))] if rest else [(k + 1, v) for v in args[k + 1:k + 2]])
                    break
                if valued is None or a[j] in valued or not a[j].isalnum():
                    break
    return out


def _values(args: list[str], names: tuple[str, ...], valued: str | None = None) -> list[str]:
    return [value for _, value in _values_at(args, names, valued)]


def _seq(words: list[str], *seq: str) -> bool:
    """The words ``seq`` stand next to each other near the start of ``words``."""
    return any(words[k:k + len(seq)] == list(seq) for k in range(min(len(words), 8)))


def _dry(args: list[str]) -> bool:
    return any(a in ("--dry-run", "--dryrun", "--dry-run=client", "--dry-run=server", "--dry-run=true") for a in args)


# Options of the programs of these rules that take no value, so that a word after one is an option of its own.
_TAKES_NO_VALUE = frozenset({"--force", "--clean", "--recursive", "--yes", "--all", "--auto-approve", "-auto-approve",
                             "--volumes",
                             "--quiet", "--all-namespaces", "--prune", "--delete", "--skip-final-snapshot", "--no-wait",
                             "--if-exists", "--linked", "--purge"})


def _given(args: list[str], *names: str) -> bool:
    """One of the words ``names`` is given as an option of its own: not after ``--``, and not right after another option, which
    may take it as its value (``psql -c 'DROP TABLE t' -F --help`` sets a separator and drops the table)."""
    for k, a in enumerate(args):
        if a == "--":
            return False
        before = args[k - 1] if k else ""
        if a in names and (not before.startswith("-") or "=" in before or before in _TAKES_NO_VALUE):
            return True
    return False


def _helps(args: list[str]) -> bool:
    return _given(args, "--help", "-help", "-h")


def _command(args: list[str], valued: frozenset[str], known: frozenset[str]) -> list[str]:
    """The words of ``args`` that are no option and no value of one. Before the command is found, a word that is no command of
    the program (``known``) and stands right after an option is the value of an option that these rules do not know
    (``kubectl --tls-server-name x delete ...``); a plugin's name stands after no option and is kept."""
    out: list[str] = []
    skip = after_option = False
    for a in args:
        if skip:
            skip = after_option = False
        elif a.startswith("-") and a != "-":
            skip = a in valued
            after_option = not skip and "=" not in a
        elif not out and after_option and a not in known:
            after_option = False
        else:
            out.append(a)
            after_option = False
    return out
