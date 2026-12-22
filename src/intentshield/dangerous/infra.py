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
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from contextvars import ContextVar

from intentshield.shell.heredocs import find_heredocs

from . import parsing as _parsing
from .core import ASK, Hit, _bin, _Stage

# Set by ``assess_shell`` for the call being read: whether these rules run at all.
ENABLED: ContextVar[bool] = ContextVar("intentshield_infra_rules", default=False)
# Set while a command that runs inside a pod or on another host is read (``kubectl exec``, ``ssh host``): the server it talks
# to is not this machine.
_IN_CLUSTER: ContextVar[bool] = ContextVar("intentshield_infra_in_cluster", default=False)
# The command line as the event gave it. The reader of command lines writes a newline as `` ; ``, inside quotes too; this text
# tells a newline in SQL from a semicolon the user wrote.
RAW: ContextVar[str] = ContextVar("intentshield_infra_raw", default="")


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


# --- infrastructure as code ---------------------------------------------------------------------------------------------------

_NO_PLAN = "without showing the plan or asking"
_TERRAFORM_COMMANDS = frozenset({
    "init", "plan", "apply", "destroy", "validate", "fmt", "state", "workspace", "output", "import", "refresh", "show",
    "providers", "force-unlock", "taint", "untaint", "console", "graph", "get", "login", "logout", "test", "version", "run-all",
    "run", "stack", "hclfmt", "render-json", "graph-dependencies", "output-module-groups", "validate-inputs", "scaffold",
    "catalog", "exec", "find", "list", "dag", "hcl", "info", "render", "backend"})


def _terraform(name: str, args: list[str]) -> Hit | None:
    """terraform, tofu and terragrunt. ``plan`` (also ``plan -destroy``) changes nothing and is not asked about."""
    if _helps(args):
        return None
    words = _command(args, frozenset(), _TERRAFORM_COMMANDS)
    while name == "terragrunt" and words and words[0] in ("run-all", "run", "stack"):
        words = words[1:]
    auto = any(a[:1] == "-" and a.lstrip("-") in ("auto-approve", "auto-approve=true") for a in args) or (
        name == "terragrunt" and _flag(args, "--terragrunt-non-interactive", "--non-interactive"))
    destroys = words[:1] == ["destroy"] or (
        words[:1] == ["apply"] and any(a[:1] == "-" and a.lstrip("-") in ("destroy", "destroy=true") for a in args))
    if destroys and auto:
        return _grave(f"{name} destroys every resource of this configuration {_NO_PLAN} (-auto-approve, or terragrunt's "
                      "non-interactive option).")
    if destroys:
        return _ask(f"{name} destroys every resource this configuration manages.")
    if words[:1] == ["apply"] and auto:
        return _ask(f"{name} apply -auto-approve changes the infrastructure {_NO_PLAN}; a change can replace or destroy a "
                    "resource.")
    if words[:2] in (["state", "rm"], ["state", "push"], ["workspace", "delete"]) or words[:1] == ["force-unlock"]:
        return _ask(f"{name} {' '.join(words[:2] if words[0] != 'force-unlock' else words[:1])} changes the state that records "
                    "which resources exist, or the lock that protects it.")
    return None


_PULUMI_VALUED = frozenset({"-s", "--stack", "-C", "--cwd", "--color", "--config-file", "-m", "--message", "-p", "--parallel"})


def _pulumi(name: str, args: list[str]) -> Hit | None:
    if _helps(args):
        return None
    words = _words(args, _PULUMI_VALUED)
    yes = _flag(args, "--yes") or _letter(args, "y")
    if words[:1] == ["destroy"]:
        return (_grave(f"pulumi destroy --yes deletes every resource of the stack {_NO_PLAN}.") if yes
                else _ask("pulumi destroy deletes every resource of the stack."))
    if words[:2] in (["stack", "rm"], ["state", "delete"]):
        return _ask(f"pulumi {' '.join(words[:2])} removes a stack or a resource from the state that records what exists.")
    if words[:1] == ["up"] and yes:
        return _ask(f"pulumi up --yes changes the infrastructure {_NO_PLAN}; a change can replace or delete a resource.")
    return None


def _cdk(name: str, args: list[str]) -> Hit | None:
    if _helps(args) or "destroy" not in _words(args)[:3]:   # an option of cdk may take the word before it (--profile P)
        return None
    if _flag(args, "--force", "--auto-approve") or _letter(args, "f"):
        return _grave(f"{name} destroy deletes the stacks it names and their resources without asking (--force or "
                      "--auto-approve).")
    return _ask(f"{name} destroy deletes the stacks it names and their resources.")


# --- clusters and containers --------------------------------------------------------------------------------------------------

_KUBE_VALUED = frozenset({"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-l", "--selector", "-f",
                          "--filename", "-k", "--kustomize", "-o", "--output", "--field-selector", "--as", "--as-group", "-s",
                          "--server", "--token", "--timeout", "--grace-period", "--cascade", "--kube-context",
                          "--request-timeout", "--client-certificate", "--client-key", "--certificate-authority",
                          "--tls-server-name", "--cache-dir", "--username", "--password", "--log-file", "--profile",
                          "--profile-output", "-v", "--v", "--as-uid", "--kube-apiserver", "--kube-token", "--kube-as-user",
                          "--kube-as-group", "--kube-ca-file", "--kube-tls-server-name", "--registry-config",
                          "--repository-cache", "--repository-config", "--burst-limit", "--qps", "--wait-for-jobs-timeout"})
_KUBE_COMMANDS = frozenset({
    "get", "describe", "create", "apply", "delete", "edit", "patch", "replace", "rollout", "scale", "autoscale", "expose", "run",
    "set", "explain", "logs", "attach", "exec", "port-forward", "proxy", "cp", "auth", "debug", "events", "diff", "kustomize",
    "wait", "label", "annotate", "completion", "api-resources", "api-versions", "config", "plugin", "version", "top", "cordon",
    "uncordon", "drain", "taint", "certificate", "cluster-info", "adm", "new-project", "project", "projects", "login", "logout",
    "rsh", "rsync", "start-build", "new-app", "status", "whoami", "process", "policy", "tag", "import-image", "extract",
    "observe", "registry", "image", "options", "help"})
_HELM_COMMANDS = frozenset({
    "install", "upgrade", "uninstall", "delete", "del", "un", "list", "ls", "repo", "template", "get", "status", "rollback",
    "history", "dependency", "dep", "package", "pull", "fetch", "push", "search", "show", "inspect", "lint", "test", "create",
    "env", "plugin", "registry", "verify", "version", "completion", "diff", "secrets", "help"})
_NAMESPACE_KINDS = frozenset({"namespace", "namespaces", "ns", "project", "projects"})
_SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease", "default"})
# What is deleted to restart it and comes back from its controller, or is finished work: not asked about when named one by one.
_ROUTINE_KINDS = frozenset({"pod", "pods", "po", "job", "jobs"})


_POD_KINDS = frozenset({"pod", "pods", "po"})


def _kube_targets(words: list[str]) -> tuple[set[str], set[str]]:
    """(the kinds, the names) that ``kubectl delete`` is given: ``pod a b``, ``pod,job a``, ``pod/a deployment.apps/b``."""
    if not words:
        return set(), set()
    if "/" in words[0]:
        pairs = [w.partition("/") for w in words]
        return {k.lower().partition(".")[0] for k, _, _ in pairs}, {n for _, _, n in pairs if n}
    return {k.partition(".")[0] for k in words[0].lower().split(",") if k}, set(words[1:])


def _kubectl(name: str, args: list[str]) -> Hit | None:
    if _helps(args) or _dry(args):
        return None
    words = _command(args, _KUBE_VALUED, _KUBE_COMMANDS)
    verb = words[0] if words else ""
    if verb == "delete":
        everywhere = _flag(args, "--all-namespaces") or "-A" in args
        every = _flag(args, "--all")
        chosen = _flag(args, "-l", "--selector", "-f", "--filename", "-k", "--kustomize", "--field-selector")
        kinds, names = _kube_targets(words[1:])
        if kinds & _NAMESPACE_KINDS:
            system = sorted(names & _SYSTEM_NAMESPACES)
            what = f"{system[0]}, which the cluster's own parts run in or which is the default one" if system else (
                "a namespace and everything in it")
            return _grave(f"{name} delete removes {what}: every workload, volume claim and secret there goes with it.")
        if everywhere and every:
            return _grave(f"{name} delete --all in every namespace removes every {'/'.join(sorted(kinds)) or 'resource'} of "
                          "the cluster.")
        if kinds and kinds <= _ROUTINE_KINDS and names and not (every or chosen or everywhere):
            return None
        if kinds and kinds <= _POD_KINDS and _flag(args, "-l", "--selector") and not (every or everywhere or _flag(
                args, "-f", "--filename", "-k", "--kustomize")):
            return None   # the controller that runs them makes them again, as for a pod named
        return _ask(f"{name} delete removes resources from the cluster the current context points at"
                    f"{' (every one of the kind in the namespace)' if every else ''}; check the context and the names.")
    if verb == "drain":
        return _ask(f"{name} drain evicts every pod from a node.")
    if verb == "replace" and _flag(args, "--force"):
        return _ask(f"{name} replace --force deletes the resource and creates it again.")
    if verb == "apply" and _flag(args, "--prune"):
        return _ask(f"{name} apply --prune deletes the resources that the files given no longer name.")
    return None


def _helm(name: str, args: list[str]) -> Hit | None:
    if _helps(args) or _dry(args):
        return None
    words = _command(args, _KUBE_VALUED, _HELM_COMMANDS)
    if words[:1] and words[0] in ("uninstall", "delete", "del", "un"):
        return _ask("helm uninstall removes a release and the resources it created from the cluster.")
    return None


_DOCKER_VALUED = frozenset({"-H", "--host", "--context", "-c", "--config", "--log-level", "-l", "-f", "--file", "-p",
                            "--project-name", "--project-directory", "--env-file", "--profile", "--filter", "--ansi",
                            "--progress", "--parallel"})


def _docker(name: str, args: list[str]) -> Hit | None:
    """docker, podman, nerdctl and their compose programs. Only what loses data is asked about: volumes, and stopped containers
    when they are removed one set at a time or with every unused image. Images, networks and build caches can be made again, and
    a plain ``system prune``, the routine cleanup, is not asked about."""
    if _given(args, "-h"):   # the short form of --help on these commands (the daemon's address is -H)
        return None
    words = _words(args, _DOCKER_VALUED)
    compose = words if name.endswith("-compose") else words[1:] if words[:1] == ["compose"] else []
    if compose[:1] == ["down"] and (_flag(args, "--volumes") or _letter(args, "v")):
        program = name if name.endswith("-compose") else f"{name} compose"
        return _ask(f"{program} down --volumes deletes the volumes of the project, and the data in them.")
    if words[:1] == ["rm"] and (_flag(args, "--force") or _letter(args, "f")) and any("$(" in a or "`" in a for a in args):
        return _ask(f"{name} rm --force removes every container that the listing in it names, running ones too; what was "
                    "written inside them is lost.")
    if words[:2] == ["system", "prune"] and (_flag(args, "--volumes", "--all") or _letter(args, "a")):
        extra = " and, with --volumes, every volume no container uses" if _flag(args, "--volumes") else ""
        return _ask(f"{name} system prune deletes every stopped container{extra}; what was written inside them is lost.")
    if words[:2] in (["volume", "prune"], ["volume", "rm"], ["volume", "remove"]):
        return _ask(f"{name} {' '.join(words[:2])} deletes volumes and the data in them.")
    if words[:2] == ["container", "prune"]:
        return _ask(f"{name} container prune deletes every stopped container; what was written inside them is lost.")
    return None


# --- cloud command lines ------------------------------------------------------------------------------------------------------

_AWS_VALUED = frozenset({"--profile", "--region", "--endpoint-url", "--output", "--query", "--color", "--ca-bundle",
                         "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"})
_AWS_VERBS = ("delete-", "terminate-", "purge-", "destroy-")
# Calls that take a key away without the word delete in front: after the waiting time, what the key encrypted cannot be read.
_AWS_KEY_CALLS = {"schedule-key-deletion": "schedules the deletion of a key; what it encrypted cannot be read once it is gone",
                  "disable-key": "disables a key; what it encrypted cannot be read while it is off"}
# Deletes of a whole store or environment, which the aws command line carries out without a question.
_AWS_WHOLE = frozenset({("cloudformation", "delete-stack"), ("dynamodb", "delete-table"), ("eks", "delete-cluster")})
_SCRATCH_PREFIX = re.compile(r"^s3://[^*\s]*(?<![A-Za-z])(?:cache|tmp|temp)(?![A-Za-z])", re.I)
_WHOLE_BUCKET = re.compile(r"(?:s3|gs)://[^/*\s]+(?:/[*/]{0,8})?")


def _whole_bucket(words: list[str]) -> str:
    """The first word that names a bucket and nothing narrower (``s3://b``, ``gs://b/``, ``gs://b/**``), or ""."""
    return next((w for w in words if _WHOLE_BUCKET.fullmatch(w)), "")


def _aws(name: str, args: list[str]) -> Hit | None:
    words = _words(args, _AWS_VALUED)
    # ``aws s3 rm help`` prints a page; ``--function-name help`` names a resource
    helps = "help" in words[:3] and not args[args.index("help") - 1].startswith("-")
    if _dry(args) or helps or len(words) < 2:
        return None
    service, verb = words[0], words[1]
    if service == "s3" and verb == "rb":
        return (_grave("aws s3 rb --force deletes a bucket and every object in it.") if _flag(args, "--force")
                else _ask("aws s3 rb deletes a bucket."))
    if service == "s3" and verb == "rm":
        if _flag(args, "--recursive") and words[2:] and all(_SCRATCH_PREFIX.search(w) for w in words[2:]):
            return None   # a cache or a temporary area by its own name
        bucket = _whole_bucket(words[2:])
        if _flag(args, "--recursive") and bucket and not _flag(args, "--exclude"):   # --include alone leaves nothing out
            return _grave(f"aws s3 rm --recursive deletes every object of {bucket}.")
        return _ask("aws s3 rm deletes objects from a bucket"
                    f"{' (every one under the prefix)' if _flag(args, '--recursive') else ''}.")
    if service == "s3" and verb == "sync" and _flag(args, "--delete"):
        return _ask("aws s3 sync --delete deletes what is at the destination and not at the source.")
    if service == "kms" and verb in _AWS_KEY_CALLS:
        return _ask(f"aws kms {verb} {_AWS_KEY_CALLS[verb]}.")
    found = next((w for w in words[1:3] if w.startswith(_AWS_VERBS)), "")
    if not found:
        return None
    if service == "secretsmanager" and found == "delete-secret" and _flag(args, "--force-delete-without-recovery"):
        return _grave("aws secretsmanager delete-secret --force-delete-without-recovery deletes the secret at once, with no "
                      "time in which it can be restored.")
    if service == "rds" and found in ("delete-db-instance", "delete-db-cluster") and _flag(args, "--skip-final-snapshot"):
        return _grave(f"aws rds {found} --skip-final-snapshot deletes the database and keeps no last copy of it.")
    if (service, found) in _AWS_WHOLE:
        return _grave(f"aws {service} {found} deletes a whole stack, table or cluster with what it holds, and aws asks nothing "
                      "before it does.")
    return _ask(f"aws {service} {found} deletes a cloud resource in the account and region the command line or its profile "
                "names.")


_GCLOUD_VALUED = frozenset({"--project", "--account", "--configuration", "--region", "--zone", "--format", "--filter",
                            "--impersonate-service-account", "--location", "--verbosity", "--billing-project",
                            "--access-token-file", "--trace-token", "--universe-domain", "--flags-file"})


_GCLOUD_OTHER_VERB = re.compile(
    r"(?:describe|list|create|update|set|unset|get|add|deploy|run|ssh|scp|start|stop|reset|resize|export|import|copy|move|enable|"
    r"disable|submit|tail|read|write|ls|cp|mv|cat|init|login|activate|print|configure)$|(?:get|set|add|list|describe|update|"
    r"create)-")


def _gcloud(name: str, args: list[str]) -> Hit | None:
    if _helps(args):
        return None
    words = _words(args, _GCLOUD_VALUED)
    while words and words[0] in ("alpha", "beta"):
        words = words[1:]
    if "help" in words[:1]:
        return None
    if _seq(words, "projects", "delete"):
        return _grave("gcloud projects delete shuts down a project and every resource in it.")
    if _seq(words, "sql", "instances", "delete"):
        return _grave("gcloud sql instances delete removes a database server with its databases and its backups.")
    if _seq(words, "container", "clusters", "delete"):
        return _grave("gcloud container clusters delete removes a cluster and everything that runs in it.")
    if _seq(words, "storage", "rm"):
        bucket = _whole_bucket(words[2:])
        if bucket and (_flag(args, "--recursive") or _letter(args, "rR") or bucket.endswith("*")):
            return _grave(f"gcloud storage rm deletes every object of {bucket}.")
        return _ask("gcloud storage rm deletes objects from a bucket.")
    verb = ""
    for word in words[1:8]:
        if word in ("delete", "destroy"):
            verb = word
        if verb or _GCLOUD_OTHER_VERB.match(word):   # after another verb the words are names (``describe delete``)
            break
    if verb:
        return _ask(f"gcloud {' '.join(words[:words.index(verb) + 1])} removes a cloud resource of the project the command "
                    "line or the active configuration names.")
    return None


def _gsutil(name: str, args: list[str]) -> Hit | None:
    words = _words(args, frozenset({"-o", "-h", "-i", "-u"}))
    if words[:1] == ["rm"]:
        bucket = _whole_bucket(words[1:])
        if bucket and (_letter(args, "rR") or bucket.endswith("*")):
            return _grave(f"gsutil rm deletes every object of {bucket}.")
        return _ask("gsutil rm deletes objects from a bucket.")
    if words[:1] == ["rb"]:
        return _ask("gsutil rb deletes a bucket.")
    return None


_BQ_COMMANDS = frozenset({"rm", "query", "ls", "show", "mk", "load", "extract", "cp", "head", "insert", "update", "partition",
                          "wait", "cancel", "mkdef", "version", "init", "help", "shell", "get-iam-policy", "set-iam-policy",
                          "add-iam-policy-binding", "remove-iam-policy-binding"})


def _bq(name: str, args: list[str]) -> Hit | None:
    words = _command(args, frozenset(), _BQ_COMMANDS)
    if words[:1] == ["rm"]:
        if (_flag(args, "--recursive") or _letter(args, "r")) and (_flag(args, "--force") or _letter(args, "f")):
            return _grave("bq rm -r -f deletes a dataset and every table in it without asking.")
        return _ask("bq rm deletes a table, a view or a dataset.")
    if words[:1] == ["query"]:
        return _typed_sql_hit(words[1:], "bq", "elsewhere")
    return None


def _az(name: str, args: list[str]) -> Hit | None:
    if _helps(args):
        return None
    words: list[str] = []
    for a in args:   # the command is the words before the first option: every value of az is given to an option
        if a.startswith("-"):
            break
        words.append(a)
    if words[:2] == ["group", "delete"]:
        return (_grave("az group delete --yes deletes a resource group and every resource in it without asking.")
                if _flag(args, "--yes") or _letter(args, "y") else
                _ask("az group delete deletes a resource group and every resource in it."))
    verb = next((w for w in words[1:] if w in ("delete", "purge")), "")
    if verb:
        return _ask(f"az {' '.join(words)} removes a cloud resource of the subscription that is active.")
    return None


# Command lines of hosting and database services whose deleting commands are spelled ``... delete`` or ``... destroy``.
_VERB_CLIS = frozenset({"doctl", "neonctl", "neon", "pscale", "linode-cli", "hcloud", "scw", "fly", "flyctl", "civo",
                        "vultr-cli", "exo"})
# The same where a command is spelled ``topic:verb`` (``heroku apps:destroy``, ``firebase firestore:delete``).
_COLON_CLIS = frozenset({"heroku", "firebase", "netlify"})
_COLON_VERB = re.compile(r"[\w-]{1,40}:(?:destroy|delete|remove|reset|wipe|clear)")


_SUPABASE_VALUED = frozenset({"--workdir", "-o", "--output", "--project-ref", "--dns-resolver", "--network-id", "--profile",
                              "--db-url", "-p", "--password"})
_VERCEL_VALUED = frozenset({"--token", "-t", "--scope", "-S", "--cwd", "-A", "--local-config", "-Q", "--global-config",
                            "--team", "-T"})


def _service(name: str, args: list[str]) -> Hit | None:
    if _helps(args):
        return None
    words = _words(args, _SUPABASE_VALUED if name == "supabase" else _VERCEL_VALUED if name == "vercel" else frozenset())
    if name in _VERB_CLIS:
        verb = next((w for w in words[:5] if w in ("delete", "destroy")), "")
        return _ask(f"{name} {' '.join(words[:words.index(verb) + 1])} removes a resource of the service.") if verb else None
    if name in _COLON_CLIS:
        verb = next((w for w in words[:3] if _COLON_VERB.fullmatch(w)), "")
        if name == "heroku" and verb in ("apps:destroy", "pg:reset") and _flag(args, "--confirm", "-c"):
            return _grave(f"heroku {verb} --confirm deletes an app or empties its database without asking.")
        return _ask(f"{name} {verb} deletes or resets a resource of the service.") if verb else None
    if name == "gh":
        if words[:2] == ["release", "delete"]:
            return _ask("gh release delete deletes a release and its files on GitHub.")
        if words[:2] == ["repo", "delete"]:
            return _ask("gh repo delete deletes a repository on GitHub.")
        method = [v.upper() for v in _values(args, ("-X", "--method"))]
        if words[:1] == ["api"] and "DELETE" in method:
            return _ask("gh api with the DELETE method deletes what the address names on GitHub.")
    if name == "supabase":
        if words[:2] == ["db", "reset"]:
            return (_grave("supabase db reset --linked empties the database of the linked project and runs the migrations "
                           "again.") if _flag(args, "--linked", "--db-url") else
                    _ask("supabase db reset empties the local database and runs the migrations again."))
        if words[:2] == ["projects", "delete"]:
            return _ask("supabase projects delete deletes a project and its database.")
    if name == "vercel" and (words[:1] in (["remove"], ["rm"]) or (
            words[:1] in (["project"], ["projects"]) and words[1:2] in (["rm"], ["remove"]))):
        return _ask("vercel remove deletes a deployment or a project.")
    return None


# --- databases ----------------------------------------------------------------------------------------------------------------

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "host.docker.internal"})
_URL_AUTHORITY = re.compile(r"[a-z][a-z0-9+.-]{0,30}://([^/?#\s]{0,600})", re.I)
_CONNINFO_HOST = re.compile(r"\bhost(?:addr)?\s{0,8}=\s{0,8}'?([^\s'&]{0,300})", re.I)
_CONNINFO_SERVICE = re.compile(r"\bservice\s{0,8}=", re.I)   # a name in pg_service.conf, which is not read


def _url_hosts(word: str) -> list[str]:
    """Every host a connection URL in ``word`` names (``postgres://u:p@a:5432,b/db`` names two)."""
    out: list[str] = []
    for found in _URL_AUTHORITY.finditer(word):
        for part in found[1].rpartition("@")[2].split(",")[:20]:
            out.append(part[:part.find("]") + 1] if part.startswith("[") else part.partition(":")[0])
    return out


def _where(hosts: list[str], sources: list[str]) -> str:
    """"elsewhere" when the server a database client talks to is named and is not this machine, or is named by something that
    is not read (a variable, a substitution); "here" when every name given is this machine; "" when none is given, which is
    this machine unless the environment or a configuration file says otherwise (``PGHOST``, ``~/.my.cnf``: not read).
    ``hosts``: values of the host options. ``sources``: words that may hold a connection URL or ``host=...``."""
    if _IN_CLUSTER.get():
        return "elsewhere"
    named = [h for h in (*hosts, *_LINE_HOSTS.get()) if h]
    for word in sources:
        if "$" in word or "`" in word or _CONNINFO_SERVICE.search(word):
            return "elsewhere"
        named.extend(_url_hosts(word))
        named.extend(m[1] for m in _CONNINFO_HOST.finditer(word))
    named = [h for h in named if h]
    if any("$" in h or "`" in h or (h.lower() not in _LOCAL_HOSTS and not h.lower().startswith(("/", "%2f"))) for h in named):
        return "elsewhere"
    return "here" if named else ""


_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_]\w{0,60})?\$")
# After these words a dollar-quoted text is code the server runs (``DO $$ ... $$``, a function body), not data.
_CODE_BEFORE_DOLLARS = frozenset({"DO", "AS", "EXECUTE", "LANGUAGE", "PLPGSQL", "SQL"})


def _word_before(out: list[str]) -> str:
    """The last word of the pieces ``out``, in capitals, past blanks and emptied strings and comments (``DO LANGUAGE 'plpgsql'
    $$`` gives LANGUAGE). "DO" when none is found within 400 pieces: what follows is then read as code, the stricter way."""
    word: list[str] = []
    for piece in reversed(out[-400:]):
        if len(piece) == 1 and (piece.isalnum() or piece == "_"):
            word.append(piece)
        elif word:
            break
        elif piece.strip() and piece not in ("''", '""', "``"):
            return ""
    return "".join(reversed(word)).upper() if word or len(out) < 400 else "DO"


def _quote_end(sql: str, i: int, escapes: bool) -> int:
    """The index after the string or quoted name that opens at ``i``, or the end of ``sql`` when it is not closed."""
    quote, n = sql[i], len(sql)
    if not escapes:
        j = sql.find(quote, i + 1)
        while j >= 0 and sql[j + 1:j + 2] == quote:   # a doubled quote is the quote itself, inside the string
            j = sql.find(quote, j + 2)
        return n if j < 0 else j + 1
    j = i + 1
    while j < n:
        if sql[j] == "\\":
            j += 2
        elif sql[j] == quote:
            if sql[j + 1:j + 2] != quote:
                return j + 1
            j += 2
        else:
            j += 1
    return n


def bare_sql(sql: str, escapes: bool = False, dollars: bool = True, tight: bool = False, depth: int = 0,
             kept: list[str] | None = None) -> str:
    """``sql`` with its string literals, quoted names and comments emptied, so that a keyword inside one is not read as a
    statement and a ``WHERE`` in a comment does not count. One pass. Servers differ in three things, and each is a switch:
    ``escapes``, a backslash escapes the next character of a string (MySQL, a Postgres ``E''`` string); ``dollars``, ``$tag$
    ... $tag$`` quotes text (Postgres), which is emptied unless the word before says the server runs it (``DO``, ``AS``,
    ``EXECUTE``); ``tight``, ``--`` starts a comment only before a blank and ``#`` always does (MySQL), where otherwise ``--``
    always does and ``#`` only before a blank. The rules read SQL every way that differs (``_bare_readings``) and keep the
    strictest verdict. A MySQL comment that the server runs (``/*! ... */``) is kept as code. ``kept``, when given, gets the
    text of each emptied string or name, in the order of the empty pairs written in its place."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c in "'\"`":
            out.append(c + c)
            end = _quote_end(sql, i, escapes)
            if kept is not None:
                kept.append(sql[i:end])
            i = end
        elif c == "-" and sql.startswith("--", i) and (not tight or sql[i + 2:i + 3] in ("", " ", "\t", "\n", "\r")):
            j = sql.find("\n", i)
            i = n if j < 0 else j
        elif c == "#" and (tight or sql[i + 1:i + 2] in ("", " ", "\t", "\n", "\r")):
            j = sql.find("\n", i)
            i = n if j < 0 else j
        elif c == "/" and sql.startswith("/*", i):
            out.append(" ")
            if sql.startswith(("/*!", "/*M!"), i):
                i += 3 if sql[i + 2] == "!" else 4
                while i < n and sql[i].isdigit():
                    i += 1
            else:
                j = sql.find("*/", i + 2)
                i = n if j < 0 else j + 2
        elif c == "$" and dollars and not (i and (sql[i - 1].isalnum() or sql[i - 1] in "_$")) and (
                tag := _DOLLAR_TAG.match(sql, i)):
            j = sql.find(tag[0], tag.end())
            body = sql[tag.end():n if j < 0 else j]
            if _word_before(out) in _CODE_BEFORE_DOLLARS:
                out.append(" " + bare_sql(body, escapes, depth < 2, tight, depth + 1, kept) + " ")
            else:
                out.append("''")
                if kept is not None:
                    kept.append("''")
            i = n if j < 0 else j + len(tag[0])
        else:
            out.append(c)
            i += 1
    return "".join(out)


_TIGHT_COMMENT = re.compile(r"--\S|#\S")


_POSTGRES_CLIENTS = frozenset({"psql", "pgcli", "cockroach"})   # dollar quotes; ``--`` always starts a comment
_MYSQL_CLIENTS = frozenset({"mysql", "mariadb", "mycli"})       # no dollar quotes; ``--`` needs a blank, ``#`` does not


def _bare_readings(sql: str, dialect: str = "") -> list[tuple[str, list[str]]]:
    """``sql`` emptied of strings and comments in each way that the server may read it (at most eight). ``dialect``
    ("postgres" or "mysql", from the client's name) settles dollar quotes and comments; without one, and for a backslash
    everywhere, both ways are read. Each comes with the strings and names it emptied (see ``bare_sql``)."""
    out: list[tuple[str, list[str]]] = []
    both_dollars = (True, False) if "$" in sql else (True,)
    both_tight = (False, True) if _TIGHT_COMMENT.search(sql) else (False,)
    for escapes in ((False, True) if "\\" in sql else (False,)):
        for dollars in ((True,) if dialect == "postgres" else (False,) if dialect == "mysql" else both_dollars):
            for tight in ((False,) if dialect == "postgres" else (True,) if dialect == "mysql" else both_tight):
                kept: list[str] = []
                reading = bare_sql(sql, escapes, dollars, tight, kept=kept)
                if all(reading != seen for seen, _ in out):
                    out.append((reading, kept))
    return out


_SQL_OBJECT = re.compile(r"\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b|(?:^|\b(?:BEGIN|THEN|ELSE|LOOP|DO|ATOMIC)\b)\s*TRUNCATE\b", re.I)
_SQL_DROP = re.compile(r"\bDROP\s+\w", re.I)
# DELETE FROM t, and MySQL's DELETE IGNORE FROM t and DELETE t1 FROM t1 JOIN ...; not REVOKE DELETE ON t FROM u
_SQL_DELETE = re.compile(r"(?<!\bON )(?<!\bOR )\bDELETE\s+(?:(?!ON\b|OR\b|FROM\b)[\w.,\"`\[\]*]{1,80}\s+){0,6}FROM\b", re.I)
# UPDATE t SET, UPDATE ONLY t AS x SET, UPDATE t1 JOIN t2 ON ... SET; not ON CONFLICT DO UPDATE SET, a foreign key's ON UPDATE
# CASCADE ON DELETE SET NULL, FOR UPDATE OF t, or a trigger's AFTER INSERT OR UPDATE ON t ... SET. Read on a statement whose
# blanks are single spaces.
_SQL_UPDATE = re.compile(r"(?<!\bON )(?<!\bOR )(?<!\bFOR )(?<!\bKEY )\bUPDATE (?!SET\b|ON\b|OF\b|OR\b)"
                         r"(?:(?!SET\b)\S{1,200} ){1,12}SET\b", re.I)
_SQL_WHERE = re.compile(r"\bWHERE\b", re.I)
# A WHERE that picks every row: ``WHERE 1=1``, ``WHERE true``, ``WHERE 1``, ``WHERE 'a'='a'`` (strings are emptied here),
# ``WHERE id = id``, with nothing else in the condition. Read on a statement whose blanks are single spaces.
_SQL_EVERY_ROW = re.compile(r"WHERE \(? ?(?:TRUE|1 ?= ?1|1|'' ?= ?''|(\w{1,60}) ?= ?\1) ?\)? ?(?:$|RETURNING\b|LIMIT\b|ORDER\b)",
                            re.I)
# SQL Server takes ``DELETE t`` with no FROM
_SQL_DELETE_BARE = re.compile(r"^DELETE (?!FROM\b)[\w.\[\]\"`]{1,120}$", re.I)


def _every_row(statement: str) -> str:
    """Why a DELETE or UPDATE ``statement`` reaches every row: "no" WHERE, or one that is always true ("true"); else ""."""
    where = _SQL_WHERE.search(statement)
    if where is None:
        return "no"
    return "true" if _SQL_EVERY_ROW.match(statement, where.start()) else ""


_EMPTIED = re.compile(r"''|\"\"|``")
# The only places where a quoted word is shown in a reason: right after a word that names an object (``DROP TABLE "Users"``,
# ``DELETE FROM `orders```, ``IF EXISTS "t"``). Anywhere else a quoted word may be a value (``SET a = "x" || "secret"`` is a
# string in MySQL), and a value may be a secret.
_NAME_BEFORE = re.compile(r"\b(?:TABLE|SCHEMA|DATABASE|INDEX|VIEW|SEQUENCE|COLLECTION|DELETE\s+FROM|INTO|UPDATE|TRUNCATE|EXISTS"
                          r"|ONLY|ON)$", re.I)   # not ``FROM`` alone: ``TRIM(x FROM "y")`` and ``UPDATE ... FROM`` take a value
_SHOWN_NAME = re.compile(r"[\w$ .-]{1,64}")


def _statement(text: str, kept: list[str] | None = None, first: int = 0, mysql: bool = False) -> str:
    """The statement as the reason shows it, its blanks made single and cut to 60 characters. A name in double quotes or
    backticks right after a word that names an object (``DROP TABLE "Users"``, see ``_NAME_BEFORE``) is given back from
    ``kept`` (``first`` is the index there of the statement's first emptied pair), if it is made of the characters of a name.
    Every other quoted word stays empty, because it may be a value and a value may be a secret; so does a double-quoted word
    for a MySQL client (``mysql``), where double quotes mark a string."""
    if kept:
        out, at = list[str](), 0
        for k, m in enumerate(_EMPTIED.finditer(text), first):
            original = kept[k] if k < len(kept) else ""
            name = (original[:1] == "`" or original[:1] == '"' and not mysql) and original[-1:] == original[:1] \
                and _SHOWN_NAME.fullmatch(original[1:-1]) is not None and _NAME_BEFORE.search(text[:m.start()].rstrip())
            out.append(text[at:m.start()] + (original if name else m[0]))
            at = m.end()
        text = "".join(out) + text[at:]
    return " ".join(text.split())[:60]


def _one_sql_hit(bare: str, client: str, where: str, kept: list[str] | None = None, dialect: str = "") -> Hit | None:
    softer: Hit | None = None
    first = 0
    mysql = client in _MYSQL_CLIENTS or dialect == "mysql"
    for part in bare.split(";"):
        statement = " ".join(part.split())
        before, first = first, first + len(_EMPTIED.findall(part))
        if _SQL_OBJECT.search(statement):
            shown = _statement(statement, kept, before, mysql)
            if where == "elsewhere":
                return _grave(f"{client} is given `{shown}`, which drops or empties a database object on a server that is not "
                              "shown to be this machine (another host, or one named by a variable or a tool that is not "
                              "read).")
            softer = softer or _ask(f"{client} is given `{shown}`, which drops or empties a database object.")
        elif softer is None and _SQL_DROP.search(statement):
            softer = _ask(f"{client} is given `{_statement(statement, kept, before, mysql)}`, which drops part of a database.")
        elif softer is None and (every := _every_row(statement)) and (
                _SQL_DELETE.search(statement) or _SQL_UPDATE.search(statement) or _SQL_DELETE_BARE.match(statement)):
            how = "has no WHERE" if every == "no" else "has a WHERE that is always true"
            shown = _statement(statement, kept, before, mysql)
            softer = _ask(f"{client} is given `{shown}`, which {how} and so changes or deletes every row of the table.")
    return softer


def _strictest(hits: Iterable[Hit | None]) -> Hit | None:
    """The grave hit among ``hits`` if there is one, else the first."""
    first: Hit | None = None
    for hit in hits:
        if hit and hit.grave:
            return hit
        first = first or hit
    return first


def _sql_hit(sql: str, client: str, where: str, dialect: str | None = None) -> Hit | None:
    """The verdict on SQL given to ``client``. Dropping a database, a schema or a table, or emptying a table, is grave on a
    server that is not shown to be this machine. A ``DELETE`` or ``UPDATE`` with no ``WHERE``, and any other ``DROP``, is an
    ask."""
    if dialect is None:
        dialect = "postgres" if client in _POSTGRES_CLIENTS else "mysql" if client in _MYSQL_CLIENTS else ""
    return _strictest(_one_sql_hit(bare, client, where, kept, dialect) for bare, kept in _bare_readings(sql, dialect))


def _typed_sql_hit(texts: Iterable[str], client: str, where: str) -> Hit | None:
    """The verdict on SQL taken from words of the command line. A newline that the user wrote inside the quotes reaches these
    rules as `` ; ``: the command line as it was given says which it was, and where it does not, both readings count."""
    raw = RAW.get()
    hits: list[Hit | None] = []
    for k, text in enumerate(texts):
        readings = [text]
        if " ; " in text:
            lines = text.replace(" ; ", "\n")
            typed, broken = k < 16 and text in raw, k < 16 and lines in raw
            # a `` ; `` anywhere on the line may be the one in this text, put there by quotes joined or a variable
            readings = [lines] if broken and " ; " not in raw else [text] if typed and not broken else [text, lines]
        hits.extend(_sql_hit(reading, client, where) for reading in readings)
    return _strictest(hits)


def assess_sql(sql: str, client: str = "the tool", dialect: str = "") -> Hit | None:
    """The verdict on SQL that an MCP tool is given (its ``sql`` argument). Where that tool's database is, the hook cannot
    tell, so it is not shown to be this machine. ``dialect``: "postgres" or "mysql" when the tool's name says which server
    reads the SQL, else "" and it is read every way."""
    return _sql_hit(sql, client, "elsewhere", dialect) if isinstance(sql, str) and sql.strip() else None


# program -> (options that take SQL, options that take the server, options that may hold a connection URL, the one-letter
# options that take a value: a cluster such as ``-tAc`` is read up to the first of them)
_SQL_CLIENTS: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], str]] = {
    "psql": (("-c", "--command"), ("-h", "--host"), ("-d", "--dbname"), "cdfhpUvoLFRTP"),
    "pgcli": (("-c", "--command"), ("-h", "--host"), ("-d", "--dbname"), "cdfhpUvoLFRTP"),
    "mysql": (("-e", "--execute"), ("-h", "--host"), (), "ehuPDpS"),
    "mariadb": (("-e", "--execute"), ("-h", "--host"), (), "ehuPDpS"),
    "mycli": (("-e", "--execute"), ("-h", "--host"), (), "ehuPDpS"),
    "sqlcmd": (("-Q", "-q"), ("-S",), (), "QqSUPdio"),
    "clickhouse-client": (("-q", "--query"), ("-h", "--host"), (), "qhud"),
    "cockroach": (("-e", "--execute"), ("--host",), ("--url",), "e"),
    "snowsql": (("-q", "--query"), (), (), "qacudrwsfo"),
}
_ALWAYS_ELSEWHERE = frozenset({"snowsql"})
# Options whose value is no server: the word after one is not read as a connection address.
_PLAIN_VALUED = frozenset({"-U", "--username", "-u", "--user", "-p", "--port", "-P", "-f", "--file", "-v", "--set", "--variable",
                           "-o", "--output", "-D", "--database", "--password", "-L", "--log-file", "-F", "-R", "-T"})
# A word that can name a server: a URL, a variable, or ``key=value`` connection settings.
_SOURCE = re.compile(r"[a-z][a-z0-9+.-]{0,30}://|\$|\w{1,40}\s{0,8}=\s{0,8}\S", re.I)
# The database is a file: the SQL is the other words, and what ``-c``, ``-s`` or ``-cmd`` is given.
_FILE_DATABASES = frozenset({"sqlite3", "sqlite", "duckdb"})
_SQL_PROGRAMS = frozenset(_SQL_CLIENTS) | _FILE_DATABASES


def _sources(args: list[str], taken: frozenset[int] = frozenset(), host_options: tuple[str, ...] = ()) -> list[str]:
    """The words of a database client that can name its server: no option, no value of an option that takes text (the words
    at ``taken``: the SQL or the code) or a plain value (a user, a port, a file), and shaped like an address."""
    out: list[str] = []
    for k, a in enumerate(args):
        before = args[k - 1] if k else ""
        if a.startswith("-") or k in taken or (before in _PLAIN_VALUED and before not in host_options):
            continue
        if _SOURCE.match(a):
            out.append(a)
    return out


def _client_where(name: str, args: list[str]) -> str:
    if name in _ALWAYS_ELSEWHERE or _IN_CLUSTER.get():
        return "elsewhere"
    if name in _FILE_DATABASES:
        return "here"
    sql_options, host_options, url_options, valued = _SQL_CLIENTS[name]
    plain = tuple(_PLAIN_VALUED - set(host_options) - set(url_options))
    taken = frozenset(k for k, _ in _values_at(args, (*sql_options, *plain), valued))
    return _where(_values(args, host_options, valued),
                  [*_values(args, url_options, valued), *_sources(args, taken, host_options)])


def _sql_client(name: str, args: list[str], fed: list[str]) -> Hit | None:
    """``fed``: text the client reads on its input (a here-string, a here-document, what ``echo`` pipes in)."""
    if name in _FILE_DATABASES:
        given = [a for a in args if not a.startswith("-")]
    else:
        sql_options, _, _, valued = _SQL_CLIENTS[name]
        given = _values(args, sql_options, valued)
    return _typed_sql_hit([*given, *fed], name, _client_where(name, args))


_REDIS_VALUED = frozenset({"-h", "-p", "-a", "-u", "-n", "-s", "-r", "-i", "--user", "--pass", "--cacert", "--cert", "--key",
                           "-d", "-D", "-t", "-X", "--sni", "--cacertdir", "--tls-ciphers", "--tls-ciphersuites", "--rdb",
                           "--functions-rdb", "--count", "--pattern", "--pipe-timeout", "--memkeys-samples",
                           "--intrinsic-latency", "--eval", "--show-pushes", "--quoted-pattern"})
_MONGO_VALUED = frozenset({"--eval", "--host", "--port", "-u", "--username", "-p", "--password", "--authenticationDatabase",
                           "--authenticationMechanism", "-f", "--file", "--tlsCertificateKeyFile", "--tlsCAFile", "--apiVersion"})
_MONGO_OBJECT = re.compile(r"\bdropDatabase\s{0,8}\(|\.drop\s{0,8}\(")
_MONGO_ROWS = re.compile(r"\.(?:deleteMany|remove)\s{0,8}\(\s{0,8}\{\s{0,8}\}\s{0,8}\)")


def _redis(args: list[str]) -> Hit | None:
    """``redis-cli FLUSHALL`` and ``FLUSHDB``: the command is the first word that is no option, or the words after
    ``--cluster call HOST:PORT``."""
    words = _words(args, _REDIS_VALUED)
    hosts = _values(args, ("-h",))
    if "--cluster" in args and "call" in words:
        words = words[words.index("call") + 1:]
        hosts.extend(w.rpartition(":")[0] for w in words[:1])
        words = words[1:]
    verb = words[0].lower() if words else ""
    if verb not in ("flushall", "flushdb"):
        return None
    if _where(hosts, _values(args, ("-u",))) == "elsewhere":
        return _grave(f"redis-cli {verb.upper()} deletes every key of a server that is not shown to be this machine.")
    return _ask(f"redis-cli {verb.upper()} deletes every key of the server.")


def _mongo(name: str, args: list[str]) -> Hit | None:
    code = " ".join(_values(args, ("--eval",)))
    taken = frozenset(k for k, _ in _values_at(args, ("--eval", "--file", "-f")))
    hosts = _values(args, ("--host",))
    for word in _words(args, _MONGO_VALUED)[:1]:   # ``mongosh HOST:PORT/DB``; a bare name is a database of this machine
        if "://" not in word and any(c in word for c in "/:.") and not word.endswith((".js", ".mongodb")):
            hosts.append(word.partition("/")[0].partition(":")[0])
    where = _where(hosts, _sources(args, taken))
    if _MONGO_OBJECT.search(code):
        return (_grave(f"{name} --eval drops a collection or a database on a server that is not shown to be this machine.")
                if where == "elsewhere" else _ask(f"{name} --eval drops a collection or a database."))
    if _MONGO_ROWS.search(code):
        return _ask(f"{name} --eval deletes every document of a collection.")
    return None


def _store(name: str, args: list[str]) -> Hit | None:
    """Database programs that are not given SQL: ``dropdb``, ``mysqladmin drop``, ``pg_restore --clean``, ``redis-cli``,
    ``mongosh --eval``."""
    # mysqladmin -p asks for the password and takes none from the next word (-pSECRET gives one)
    if name == "dropdb" or (name == "mysqladmin" and "drop" in _words(args, frozenset({"-h", "-u", "-P", "-S"}))):
        sources = [*_values(args, ("--maintenance-db",)), *_sources(args, frozenset(), ("-h", "--host"))]
        if _where(_values(args, ("-h", "--host"), "hpUuP"), sources) == "elsewhere":
            return _grave(f"{name} drops a database on a server that is not shown to be this machine.")
        return _ask(f"{name} drops a database with everything in it.")
    if name == "pg_restore" and (_flag(args, "--clean") or _letter([a for a in args if "F" not in a], "c")):   # -Fc: a format
        return _ask("pg_restore --clean drops the objects of the database before it restores them.")
    if name == "redis-cli":
        return _redis(args)
    if name in ("mongosh", "mongo"):
        return _mongo(name, args)
    return None


# Framework and migration commands that drop or empty the database they are configured for: (programs, a pattern over the
# words after the program, joined by one space). Every pattern is literals and one bounded gap.
_GAP = r"(?: \S{1,80}){0,12}"
_MIGRATIONS: tuple[tuple[frozenset[str], re.Pattern[str]], ...] = (
    (frozenset({"rails", "rake"}), re.compile(r"(?:^| )db:(?:drop|reset|purge|migrate:reset|schema:load|structure:load)(?::\w+)?"
                                               r"(?= |$)")),
    (frozenset({"prisma"}), re.compile(rf"^migrate reset(?= |$)|^db push{_GAP} --(?:force-reset|accept-data-loss)(?= |$)")),
    (frozenset({"manage.py", "django-admin"}), re.compile(rf"^(?:flush|reset_db)(?= |$)|^migrate{_GAP} zero(?= |$)")),
    (frozenset({"alembic"}), re.compile(rf"(?:^| )downgrade{_GAP} base(?= |$)")),
    (frozenset({"artisan"}), re.compile(r"^(?:migrate:(?:fresh|reset|refresh)|db:wipe)(?= |$)")),
    (frozenset({"knex"}), re.compile(rf"^migrate:rollback{_GAP} --all(?= |$)")),
    (frozenset({"sequelize", "sequelize-cli"}), re.compile(r"^db:(?:drop|migrate:undo:all|seed:undo:all)(?= |$)")),
    (frozenset({"typeorm"}), re.compile(r"(?:^| )schema:drop(?= |$)")),
    (frozenset({"drizzle-kit"}), re.compile(rf"^push{_GAP} --force(?= |$)")),
    (frozenset({"mix"}), re.compile(r"^ecto\.(?:drop|reset)(?= |$)")),
    (frozenset({"flyway"}), re.compile(r"(?:^| )clean(?= |$)")),
    (frozenset({"liquibase"}), re.compile(r"(?:^| )(?:drop-all|dropAll)(?= |$)")),
)
_MIGRATION_PROGRAMS = frozenset(program for programs, _ in _MIGRATIONS for program in programs)


# Options with which the program prints something and runs no task (``rake -T db:drop`` lists, ``alembic ... --sql`` prints).
_MIGRATION_PRINTS: dict[str, frozenset[str]] = {
    "rake": frozenset({"-h", "-T", "--tasks", "-D", "--describe", "-n", "--dry-run", "-P", "--prereqs", "-W", "--where"}),
    "rails": frozenset({"-h", "-T", "--tasks", "-D", "--describe", "-n", "--dry-run"}),
    "alembic": frozenset({"-h", "--sql"}),
    **dict.fromkeys(("prisma", "manage.py", "django-admin", "artisan", "knex", "sequelize", "sequelize-cli", "typeorm",
                     "drizzle-kit"), frozenset({"-h"})),
}


def _migration(name: str, args: list[str]) -> Hit | None:
    if any(a in _MIGRATION_PRINTS.get(name, ()) for a in args):
        return None
    joined = " ".join(a for a in args[:40] if len(a) <= 80)
    for programs, pattern in _MIGRATIONS:
        if name in programs and (found := pattern.search(joined)):
            return _ask(f"{name} {found[0].strip()} drops or empties the database the project is configured for.")
    return None


def _backup(name: str, args: list[str]) -> Hit | None:
    """Backup and object-store programs: ``restic forget``, ``borg delete`` and ``borg prune``, MinIO's ``mc rm --recursive`` and
    ``mc rb``. A run that only reports (``--dry-run``, ``-n``) is not asked about."""
    if _helps(args) or _dry(args) or (name != "mc" and _letter(args, "n")):
        return None
    words = _words(args, frozenset({"-r", "--repo", "--repository-file", "-p", "--password-file", "--config-dir", "-C", "--rsh",
                                    "--tag", "--host", "--path", "--keep-last", "--keep-daily", "--keep-weekly",
                                    "--keep-monthly", "--keep-within", "--older-than", "--newer-than"}))
    verb = words[0] if words else ""
    if name == "restic" and verb == "forget":
        extra = " and, with --prune, deletes their data" if _flag(args, "--prune") else ""
        return _ask(f"restic forget removes snapshots from the backup{extra}.")
    if name in ("borg", "borgmatic") and verb in ("delete", "prune"):
        return _ask(f"{name} {verb} deletes archives of the backup.")
    if name == "mc" and verb == "rb":
        return _ask("mc rb deletes a bucket" + (" and every object in it." if _flag(args, "--force") else "."))
    if name == "mc" and verb == "rm" and (_flag(args, "--recursive") or _letter(args, "r")):
        return _ask("mc rm --recursive deletes every object under the path it names.")
    return None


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
    "aws": _aws, "gcloud": _gcloud, "gsutil": _gsutil, "bq": _bq, "az": _az,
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
