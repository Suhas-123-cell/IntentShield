"""Infrastructure as code, clusters, containers and the command lines of the clouds: which of their commands delete something."""
from __future__ import annotations

import re

from .core import Hit
from .infra_sql import _typed_sql_hit
from .infra_words import _ask, _command, _dry, _flag, _given, _grave, _helps, _letter, _seq, _values, _words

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


_RCLONE_DELETES = frozenset({"purge", "delete", "deletefile", "rmdir", "rmdirs", "cleanup"})
_RCLONE_VALUED = frozenset({"--config", "--transfers", "--checkers", "--include", "--exclude", "--filter", "--log-file",
                            "--bwlimit", "--log-level", "--min-age", "--max-age", "--min-size", "--max-size", "--filter-from",
                            "--files-from"})


def _rclone(name: str, args: list[str]) -> Hit | None:
    words = _words(args, _RCLONE_VALUED)
    if words[:1] and words[0] in _RCLONE_DELETES and not _dry(args) and "-n" not in args:
        return _ask(f"rclone {words[0]} deletes files on {words[1] if len(words) > 1 else 'the remote'}.")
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
