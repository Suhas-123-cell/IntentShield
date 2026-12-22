"""The rules for infrastructure, database and publishing commands (on with ``--builtin-tools``; ``--no-infra-rules`` turns them
off).

The other rules of this package read what a command does to this machine and to the user's secrets. These read what it does to
things that live elsewhere and cannot be put back from a checkout: cloud resources (``terraform destroy``,
``aws ... delete-*``, ``gcloud ... delete``, ``az ... delete``), a cluster (``kubectl delete``, ``helm uninstall``), container
volumes (``docker volume prune``) and the rows of a database (``DROP TABLE`` given to ``psql``, ``rails db:drop``,
``redis-cli FLUSHALL``).

Every rule here is an ask: the hook cannot tell a sandbox from production, so a person decides. Two kinds:

* an ask, which the user's allow list may relax and ``--review never`` drops, like the other asks of the text rules;
* a grave ask (``Hit.grave``), for a command that wipes a whole store or environment and carries the flag that skips the
  tool's own confirmation, or that drops or empties a database object on a server that is not shown to be this machine. The
  allow list does not relax it, and with ``--review never``, where there is no one to ask, the hook refuses it.

Publishing a package or deleting a release is asked about too: what a registry has served cannot be taken back.

The rules are written from the documented commands of each program, not from a test set. They read the words of one command: a
script, a Makefile target, a migration file or SQL in a file (``psql -f``) is not opened.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from intentshield.shell.heredocs import find_heredocs

from . import parsing as _parsing
from .core import Hit, _bin, _Stage
from .infra_cloud import (
    _COLON_CLIS,
    _VERB_CLIS,
    _aws,
    _az,
    _bq,
    _cdk,
    _docker,
    _gcloud,
    _gsutil,
    _helm,
    _kubectl,
    _pulumi,
    _rclone,
    _service,
    _terraform,
)
from .infra_sql import (
    _FILE_DATABASES,
    _MIGRATION_PROGRAMS,
    _SQL_PROGRAMS,
    _backup,
    _client_where,
    _migration,
    _sql_client,
    _sql_hit,
    _store,
)
from .infra_words import (
    _IN_CLUSTER,
    _LINE_HOSTS,
    ENABLED,
    REMOTE_SHELLS,
    SERVER_VARIABLES,
    _ask,
    _dry,
    _given,
    _helps,
    _line_hosts,
    _words,
    elsewhere,
    line_variables,
)

# --- publishing ---------------------------------------------------------------------------------------------------------------

_PUBLISH_VALUED = frozenset({"--workspace", "-w", "--filter", "-F", "--prefix", "-C", "--dir", "--cwd", "--registry", "--tag",
                             "--color", "--config", "--manifest-path", "--repository", "-r"})


def _publish(argv: list[str]) -> Hit | None:
    """``npm publish`` and its like: a released version cannot be taken back, or only with limits."""
    name, args = _bin(argv[0]), argv[1:]
    if name in ("python", "python3") and args[:2] == ["-m", "twine"]:
        name, args = "twine", args[2:]
    if name not in ("npm", "pnpm", "yarn", "bun", "cargo", "twine") or _helps(args) or _dry(args):
        return None
    words = _words(args, _PUBLISH_VALUED)
    if name == "cargo" and words[:1] and words[0].startswith("+"):
        words = words[1:]
    if name == "twine":
        return _ask("twine upload publishes a package to a registry.") if words[:1] == ["upload"] else None
    if words[:1] == ["publish"] or name == "yarn" and words[:2] == ["npm", "publish"]:
        return _ask(f"{name} publish releases a package to a registry.")
    return None


# --- one command --------------------------------------------------------------------------------------------------------------

_HANDLERS = {
    **dict.fromkeys(("restic", "borg", "borgmatic", "mc"), _backup),
    **dict.fromkeys(("terraform", "tofu", "terragrunt"), _terraform), "pulumi": _pulumi, "cdk": _cdk, "cdktf": _cdk,
    "kubectl": _kubectl, "oc": _kubectl, "helm": _helm,
    **dict.fromkeys(("docker", "podman", "nerdctl", "docker-compose", "podman-compose"), _docker),
    "aws": _aws, "gcloud": _gcloud, "gsutil": _gsutil, "rclone": _rclone, "bq": _bq, "az": _az,
    **dict.fromkeys((*_VERB_CLIS, *_COLON_CLIS, "gh", "supabase", "vercel"), _service),
    **dict.fromkeys(("dropdb", "mysqladmin", "pg_restore", "redis-cli", "mongosh", "mongo"), _store),
    **dict.fromkeys(_MIGRATION_PROGRAMS, _migration),
}
# Programs that start another program named among their words (``npx prisma``, ``python manage.py``, ``php artisan``).
_LAUNCHERS = frozenset({"npx", "pnpx", "bunx", "yarn", "pnpm", "npm", "bun", "python", "python3", "php", "ruby", "node", "dotenv",
                        "doppler", "op", "aws-vault", "chamber"})


# Programs that run a command in a container or a pod (``docker exec db psql ...``, ``docker run IMAGE terraform ...``,
# ``kubectl exec db-0 -- psql ...``): the command is read, since what it deletes is gone wherever it ran.
_CONTAINER_RUNNERS = frozenset({"docker", "podman", "nerdctl", "docker-compose", "podman-compose", "kubectl", "oc"})
_CLUSTER_RUNNERS = frozenset({"kubectl", "oc"})


def _known(word: str) -> str:
    """The program of these rules that ``word`` names, or ""."""
    name = _bin(word)
    return name if not word.startswith("-") and (name in _HANDLERS or name in _SQL_PROGRAMS) else ""


def _program(argv: list[str]) -> tuple[str, list[str], bool]:
    """(the program these rules know, the words after it, True when it runs in a pod), or ("", [], False)."""
    name = _bin(argv[0])
    if name in _CONTAINER_RUNNERS:
        at = next((k for k, w in enumerate(argv[1:8], 1) if w in ("exec", "run")), 0)
        for k in range(at + 1, len(argv) if at else 0):
            inner = _known(argv[k]) if ":" not in argv[k] and "=" not in argv[k] else ""
            if inner and inner not in _CONTAINER_RUNNERS:
                return inner, argv[k + 1:], name in _CLUSTER_RUNNERS
    if name in _HANDLERS or name in _SQL_PROGRAMS:
        return name, argv[1:], False
    if name in _LAUNCHERS:
        for k, word in enumerate(argv[1:], 1):
            if _known(word):
                return _bin(word), argv[k + 1:], False
    return "", [], False


# Programs that go on with their work when given --help: ``mix`` hands it to the task, which does not know it, and the file
# databases are not shown to stop at it wherever it stands.
_NO_HELP_OPTION = frozenset({"mix", *_FILE_DATABASES})
_SERVER_ASSIGNED = re.compile(r"(?:" + "|".join(sorted(SERVER_VARIABLES)) + r")=[^\s;|&]{0,300}")
_SERVER_EXPORTED = re.compile(r"(?<![\w$])export[ \t]{1,8}(" + _SERVER_ASSIGNED.pattern + ")")


def piped_texts(argv: list[str]) -> list[str]:
    """The text that ``echo ...`` or ``printf ...`` writes, as the client it is piped into reads it. ``printf`` and ``echo -e``
    turn ``\\n`` into a newline; a plain ``echo`` does so in some shells and not in others, so both are read."""
    name = _bin(argv[0])
    flags = [a for a in argv[1:3] if a[:1] == "-" and a[1:].isalpha() and set(a[1:]) <= set("neE")] if name == "echo" else []
    text = " ".join(argv[1 + len(flags):])
    decoded = text.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\n") if "\\" in text else text
    if decoded == text or name == "printf" or any("e" in flag for flag in flags):
        return [decoded]
    return [text, decoded]


def stage_hits(stage: _Stage, fed: Iterable[str] = ()) -> list[Hit]:
    """The asks of these rules for one command, as the shell rules read it (a wrapper such as ``sudo`` or ``env`` taken off).
    ``fed``: text the command reads on its input, beyond its own here-strings."""
    if not ENABLED.get() or not stage.argv:
        return []
    if published := _publish(stage.argv):
        return [published]
    fed = list(fed)
    name, args, in_cluster = _program(stage.argv)
    if not name and fed and _bin(stage.argv[0]) in REMOTE_SHELLS:   # ``echo 'DROP TABLE t' | ssh host psql app``
        words = " ".join(stage.argv[1:]).split()
        at = next((k for k, w in enumerate(words) if _known(w) in _SQL_PROGRAMS), -1)
        name, args, in_cluster = (_bin(words[at]), words[at + 1:], True) if at >= 0 else ("", [], False)
    if not name or (name not in _NO_HELP_OPTION and _given(args, "--help", "--version")):
        return []
    token = _IN_CLUSTER.set(in_cluster or _IN_CLUSTER.get())
    hosts_token = _LINE_HOSTS.set((*_LINE_HOSTS.get(), *_line_hosts(stage.assigns)))
    try:
        if name in _SQL_PROGRAMS:
            hit = _sql_client(name, args, [*(target for op, target in stage.redirects if op == "<<<"), *fed])
        else:
            hit = _HANDLERS[name](name, args)
    finally:
        _LINE_HOSTS.reset(hosts_token)
        _IN_CLUSTER.reset(token)
    return [hit] if hit else []


_SHELLS = _parsing._SHELLS


def _opening(line: str) -> tuple[list[str], str, list[str], bool, bool]:
    """Of the line that opens a here-document: (the variables its database client is given, the client or "", the client's
    words, True when the client runs behind a remote shell, True when a shell stands in the line and no client does). The
    command the client stands in starts after the last ``;``, ``&&`` or ``||`` before it; a pipe is part of it."""
    words = [w.strip("'\"").lstrip("({") for w in line.split()]
    programs = [_bin(w) for w in words]
    at = next((k for k, w in enumerate(programs) if w in _SQL_PROGRAMS), -1)
    if at < 0:
        return [], "", [], not REMOTE_SHELLS.isdisjoint(programs), not _SHELLS.isdisjoint(programs)
    start = max((k + 1 for k in range(at) if words[k] in (";", "&&", "||", "&") or words[k].endswith(";")), default=0)
    args: list[str] = []
    skip = False
    for w in words[at + 1:]:
        if w[:1] in "|;&>)":
            break
        if not skip and not w.startswith("<"):
            args.append(w)
        skip = w in ("<<", "<<-", "<")   # the word after the operator is the delimiter or a file, no option
    own = [w for w in words[start:at] if _SERVER_ASSIGNED.fullmatch(w)]
    return own, programs[at], args, not REMOTE_SHELLS.isdisjoint(programs[start:at]), False


def heredoc_hits(text: str, depth: int = 0) -> list[Hit]:
    """The asks for SQL that a here-document feeds to a database client (``psql <<SQL ... SQL``). The shell rules drop the body
    of a here-document that no shell reads, so it is read here, with the words of the line that opens it. One that is not
    closed is read to the end of the text, as the shell reads it, and one given to a shell is read for the here-documents in
    it (``ssh host bash <<EOF``: on that host)."""
    if not ENABLED.get() or "<<" not in text:
        return []
    hits: list[Hit] = []
    exported = [(m.start(), m[1]) for m in _SERVER_EXPORTED.finditer(text)] if "export" in text else []
    lines: dict[int, tuple[list[str], str, list[str], bool, bool]] = {}   # several here-documents may open on one line
    for doc in find_heredocs(text):
        if doc.line_start not in lines:
            lines[doc.line_start] = _opening(text[doc.line_start:doc.body_start])
        own, name, args, remote, shell = lines[doc.line_start]
        body = text[doc.body_start:doc.body_end]
        if not name:
            if shell and depth < 2 and "<<" in body:
                if remote:
                    with elsewhere():
                        hits.extend(heredoc_hits(body, depth + 1))
                else:
                    hits.extend(heredoc_hits(body, depth + 1))
            continue
        if _given(args, "--help", "--version") and name not in _NO_HELP_OPTION:
            continue
        with line_variables([*(assign for pos, assign in exported if pos < doc.body_start), *own]):
            hit = _sql_hit(body, name, "elsewhere" if remote else _client_where(name, args))
        if hit:
            hits.append(hit)
    return hits
