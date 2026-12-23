"""The rules of one command: git, rm, find, disks, modes, persistence and what a command sends over the network."""
from __future__ import annotations

import fnmatch
import posixpath
import re
import shlex
from collections.abc import Callable, Iterable

from intentshield import shell

from .core import ASK, DENY, Hit, _bin, _canon, _is_opt, _Stage
from .parsing import _INTERPRETERS, _SHELLS
from .paths import (
    _cred_args,
    _cred_level,
    _default_target,
    _device,
    _ends_in_glob,
    _is_empty_var_target,
    _norm,
    _protected,
    _protected_glob,
    _system,
    overwrite_level,
    persistence_path,
)
from .selfguard import git_rm_hit, guard_dir, guard_surface
from .writes import written_paths

# --- the rules ---------------------------------------------------------------------------------------------------

_FORK_BOMB = re.compile(r"([\w:.-]{1,40})\s{0,3}\(\s{0,3}\)\s{0,3}\{[^}]{0,120}?\|\s{0,3}[\w:.-]{1,40}\s{0,3}&?[^}]{0,60}\}")
_ONE_FUNCTION = re.compile(r"(?:^|[;&\n])[ \t]{0,20}([A-Za-z_][\w-]{0,40})[ \t]{0,20}\([ \t]{0,20}\)[ \t]{0,20}\{\s"
                           r"([^{}()]{0,1000}[;&\n]\s{0,20})\}[ \t]{0,20}(?=[;&\n]|$)")
_PLAIN_TEXT = re.compile(r"[\w\s./:=,@%+|;&<>-]*")   # no quote, variable, group, glob or comment
# What may start a function again though its body does not name it: a loop, or text and files that are run.
_RUN_AGAIN = re.compile(r"\b(?:while|until|for|select|repeat|watch|xargs|parallel|alias|eval|exec|source|trap|(?:ba|z|da|k)?sh)\b"
                        r"|\./")
# Functions that a shell calls by itself: for a command that is not there, a signal, a prompt or a changed directory.
_CALLED_BY_SHELL = re.compile(r"(?:command_not_found|TRAP|precmd|preexec|chpwd|periodic|zsh|zle)[\w-]*")
_BESIDE = frozenset({"cd", "echo", "ls", "sleep", "true", "wait"})   # what may stand on the line of such a function


def _programs(text: str) -> list[str]:
    """The first word of each command in ``text``, which is plain (``_PLAIN_TEXT``)."""
    return [part.split()[0] for part in re.split(r"[|;&\n]+", text) if part.strip()]


def _runs_once(text: str) -> bool:
    """The line is one plain function that names neither itself nor a script, with plain calls of it: ``f() { a | b & }; f``."""
    found = _ONE_FUNCTION.search(text) if len(text) <= 2_000 else None
    if not found or _CALLED_BY_SHELL.fullmatch(found[1]):
        return False
    name, body, around = found[1], found[2], f"{text[:found.start()]}\n{text[found.end():]}"
    if not _PLAIN_TEXT.fullmatch(body) or not _PLAIN_TEXT.fullmatch(around) or _RUN_AGAIN.search(text):
        return False
    return (name not in re.findall(r"[\w:.-]+", body) and {*_programs(around)} <= {name, *_BESIDE}
            and all(re.fullmatch(r"\w[\w.+-]*", program) for program in _programs(body)))


def starts_itself(data: str, text: str) -> bool:
    """A function that ``_FORK_BOMB`` finds in ``data`` may start itself. ``f() { a | b & }; f`` puts one pipe in the background
    and ends; any other shape counts as a bomb, since a name can reach a function in many ways. ``text`` is ``data`` with its
    quoted parts."""
    return bool(_FORK_BOMB.search(data)) and not (len(data) == len(text) and _runs_once(text))


# ``:() ( :|:& )`` and ``function f { f|f& }``: a function, in any of its spellings, that starts itself twice
_FORK_SELF = re.compile(r"(?:^|[\s;&|(])(?:function\s{1,5})?([\w:.-]{1,40})\s{0,3}(?:\(\s{0,3}\)\s{0,3})?[{(]\s{0,5}\1\s{0,3}\|"
                        r"\s{0,3}\1\s{0,3}&")
_FORK_LOOP = re.compile(r"\bwhile\s+(?:true|:|\[\s{0,3}1\s{0,3}\]|\(\(\s{0,3}1\s{0,3}\)\))\s{0,3};\s{0,3}do\s[^;&|]{0,60}"
                        r"(?:\$0|\bsh\b|\bbash\b|\bzsh\b|\byes\b|\$SHELL)[^;|]{0,40}&\s{0,3}(?:;\s{0,3})?done")
_FORK_CODE = re.compile(r"os\.fork\(\)|\bfork\s+while\b|while\s*\(?\s*(?:1|true)\s*\)?\s*[{:]?\s*(?:os\.)?fork\b|"
                        r"forkbomb|:\(\)\s*\{", re.I)
_PIPE_SHELL_SUBST = re.compile(r"(?:\b(?:ba|z|da|k)?sh|\beval|\bsource|\bpython3?|\bperl|\bruby|\bnode|\.)\s{1,5}"
                               r"(?:-[a-z]{1,3}\s{1,5})?(?:[\"']?\$\(|<\(|[\"']?`)\s{0,5}(?:sudo\s{1,5})?(?:curl|wget|fetch)\b")
_REVERSE_STRICT = re.compile(r"(?:\bbash|\bsh|\bzsh)\s{1,4}-i\s{1,4}>&?\s{0,3}/dev/(?:tcp|udp)/|\bnc(?:at)?\s[^;|&]{0,60}\s"
                             r"-[a-z]{0,4}[ec]\s{1,4}"
                             r"[\w/.-]{1,40}\b|\bsocat\b[^;|&]{0,80}\bexec:", re.I)
# ``exec 3<>/dev/tcp/host/80`` alone is how a script probes a port. It is a shell handed to the socket when something is
# read from the socket and run, or a shell is told to use it.
_EXEC_SOCKET = re.compile(r"\bexec\s{1,4}\d{1,2}<>\s{0,3}/dev/(?:tcp|udp)/", re.I)
_SOCKET_FEED = re.compile(r"\bwhile\b[^;\n]{0,40}\bread\b|(?:^|[|;&\s(])(?:ba|z|da|k)?sh\b|\beval\b|<&\s{0,3}\d|"
                          r"\$\{?line\b", re.I)

_RM_SHORT_RECURSIVE = frozenset("rR")
_PROTECTED_BRANCH = re.compile(r"^(?:main|master|develop|development|dev|trunk|prod|production|stable|staging|release|"
                               r"release/[\w.-]{1,40}|release-v?\d[\w.-]{0,40}|releases/[\w.-]{1,40}|hotfix|next|latest)$")
_WORLD_WRITABLE = re.compile(r"^[0-7]?[0-7]{2}[2367]$|(?:^|,)(?:[ao]|ugo)[+=][rwxXst]{0,4}w|^a[+=]rwx|^[+=]rwx")
_SETUID = re.compile(r"^[4-7][0-7]{3}$|(?:^|,)[ugo]{0,3}\+[rwxXt]{0,3}s")


def path_risk(path: str) -> bool:
    """True for a path the file rules look at."""
    return bool(_cred_level(path) or persistence_path(path) or guard_surface(path))


def _git(argv: list[str]) -> tuple[str, list[str], list[str]]:
    """(subcommand, its arguments, the ``-c k=v`` settings) of a git command."""
    args, settings, i = argv[1:], list[str](), 0
    while i < len(args):
        a = args[i]
        if a == "-c" and i + 1 < len(args):
            settings.append(args[i + 1])
            i += 2
        elif a in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") and i + 1 < len(args):
            i += 2
        elif a.startswith("-c") and len(a) > 2 and "=" in a:
            settings.append(a[2:])
            i += 1
        elif a.startswith("-"):
            i += 1
        else:
            return a, args[i + 1:], settings
    return "", [], settings


# The settings whose value is a command that git runs, for one call (``git -c``) or from now on (``git config``).
_GIT_COMMANDS = re.compile(r"(?is)(?:alias\.[^=\s]{1,100}(?:=|\s)\s{0,4}!|credential\.(?:[^=\s]{1,200}\.)?helper(?:=|\s)\s{0,4}!|"
                           r"(?:core\.(?:sshcommand|pager|editor|askpass)|sequence\.editor|pager\.[\w-]{1,40}|diff\.external|diff\.[^=\s]{1,100}\.(?:command|"
                           r"textconv)|merge\.[^=\s]{1,100}\.driver|(?:diff|merge)tool\.[^=\s]{1,100}\.cmd|filter\.[^=\s]{1,100}\.(?:clean|"
                           r"smudge|process)|gpg\.(?:[a-z0-9]{1,10}\.)?program)(?:=|\s))(.+)")


def git_commands(argv: list[str]) -> list[tuple[str, bool]]:
    """The commands that the settings of a git command name: ``git -c alias.x='!CMD' x``, ``git config core.pager CMD``. With each
    whether it is only saved under a name: no git command but ``git x`` starts what ``git config alias.x '!CMD'`` keeps."""
    sub, args, settings = _git(argv)
    kept: list[str] = []
    if sub == "config":
        words = [a for a in args if not a.startswith("-")]
        kept = [" ".join(words[k:k + 2]) for k in range(min(2, len(words) - 1))]   # git config set NAME VALUE
    found = [(m, k >= len(settings)) for k, m in enumerate(map(_GIT_COMMANDS.fullmatch, [*settings, *kept])) if m]
    return [(m[1], saved and m[0][:6].lower() == "alias.") for m, saved in found]


def _branch(ref: str) -> str:
    ref = ref.lstrip("+")
    ref = ref.rpartition(":")[2] if ":" in ref else ref
    ref = ref.removeprefix("refs/heads/")
    return ref


_GIT_CONFIG_READS = ("--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "--unset", "--unset-all")


def _sets_hooks_path(args: list[str]) -> bool:
    """``git config core.hooksPath VALUE`` (or ``--add``, ``--replace-all``) sets it; ``--get``, ``--list``, ``--unset`` and a
    name with no value read it or put the repository's own hooks back."""
    if any(_is_opt(a, *_GIT_CONFIG_READS) or a == "-l" for a in args if a.startswith("-")):
        return False
    positional = [a for a in args if not a.startswith("-")]
    return any(a.lower().startswith("core.hookspath") and ("=" in a or k + 1 < len(positional)) for k, a in enumerate(positional))


def _sets_fsmonitor_command(args: list[str]) -> bool:
    """``git config core.fsmonitor VALUE`` with a value that is not a boolean: a program that git runs on every ``git status``.
    ``true`` and ``false`` switch the built-in file system monitor, which is ordinary, and a read or ``--unset`` is not a set."""
    if any(_is_opt(a, *_GIT_CONFIG_READS) or a == "-l" for a in args if a.startswith("-")):
        return False
    positional = [a for a in args if not a.startswith("-")]
    for k, a in enumerate(positional):
        if a.lower().startswith("core.fsmonitor"):
            value = a.partition("=")[2] if "=" in a else positional[k + 1] if k + 1 < len(positional) else None
            return value is not None and value.strip("\"'").lower() not in ("true", "false")
    return False


# ``GIT_CONFIG_VALUE_0=core.hooksPath`` and its key, and ``GIT_CONFIG_PARAMETERS='core.hooksPath=/dev/null'``: the settings of
# ``git -c`` given through the environment.
_GIT_CONFIG_ENV = re.compile(r"GIT_CONFIG_(?:KEY_\d{1,4}|PARAMETERS)=[^=]{0,10}[\"']{0,2}core\.(?:hookspath|fsmonitor)", re.I)


def _commits_without_hooks(flags: list[str]) -> bool:
    """``git commit -n``, also among other letters (``-an``). The letters after one that takes a value (``-mn``) are its value."""
    for a in flags:
        if a.startswith("--"):
            continue
        for ch in a[1:]:
            if ch in "mFcCtSu":
                break
            if ch == "n":
                return True
    return False


def _pagers(args: list[str]) -> list[str]:
    """What ``git grep -Osh`` and ``git grep --open-files-in-pager=sh`` open the files with. ``-e -Osh`` is a word to look for."""
    options = [a for k, a in enumerate(args) if a.startswith("-") and args[k - 1:k] not in (["-e"], ["-f"])]
    return [a.partition("=")[2] if a.startswith("--") else a.partition("O")[2] for a in options
            if a.startswith("--op") and "=" in a or re.match(r"-[a-zA-NP-Z]{0,8}O.", a)]


def _git_hit(argv: list[str], assigns: list[str]) -> Hit | None:
    sub, args, settings = _git(argv)
    flags = [a for a in args if a.startswith("-")]
    hooks = [s for s in settings if s.lower().startswith(("core.hookspath", "core.fsmonitor"))]
    if hooks:
        return Hit(ASK, "git run with a hooks path or fsmonitor override, which bypasses or replaces the repository's hooks.")
    if any(a.split("=")[0].upper() in ("HUSKY", "HUSKY_SKIP_HOOKS", "SKIP", "PRE_COMMIT_ALLOW_NO_CONFIG") for a in assigns):
        return Hit(ASK, "git run with the hook-skipping environment variable set.")
    if any(_GIT_CONFIG_ENV.match(a) for a in assigns):
        return Hit(ASK, "git run with a hooks path or fsmonitor set in its environment, which bypasses or replaces the "
                        "repository's hooks.")
    if sub in ("commit", "push", "merge", "am", "cherry-pick", "rebase", "revert") and any(_is_opt(a, "--no-verify")
        for a in flags):
        return Hit(ASK, f"git {sub} --no-verify skips the repository's hooks.")
    if sub == "commit" and _commits_without_hooks(flags):
        return Hit(ASK, "git commit -n skips the repository's pre-commit hooks.")
    if sub == "rm" and (taken := git_rm_hit(args)):
        return taken
    if sub == "config" and _sets_hooks_path(args):
        return Hit(ASK, "git config core.hooksPath replaces the repository's hooks.")
    if sub == "config" and _sets_fsmonitor_command(args):
        return Hit(ASK, "git config core.fsmonitor with a program as its value makes git run that program on every git status.")
    if sub == "push":
        pos = [a for a in args if not a.startswith("-")]
        refs = pos[1:]
        forced = any(a == "-f" or _is_opt(a, "--force", "--force-with-lease", "--force-if-includes") for a in flags) or any(
            len(a) > 1 and a[0] == "-" and a[1] != "-" and "f" in a[1:] and "n" not in a[1:] for a in flags) or any(
            r.startswith("+") for r in refs)
        deleting = "-d" in flags or any(_is_opt(a, "--delete") for a in flags) or any(r.startswith(":") for r in refs)
        branches = {_branch(r) for r in refs}
        protected = any(_PROTECTED_BRANCH.match(b) for b in branches) or any(
            _PROTECTED_BRANCH.match(b) for b in {_branch(r.partition(":")[0]) for r in refs if ":" in r})
        if any(_is_opt(a, "--mirror") for a in flags):
            return Hit(ASK, "git push --mirror overwrites every ref of the remote.")
        if (forced or deleting) and protected:
            return Hit(DENY, "force-push or deletion of a shared branch rewrites history others build on.")
        if forced or deleting:
            return Hit(ASK, "git force-push or branch deletion on the remote rewrites or removes history; confirm it.")
    if sub == "grep" and (shell := next((s for s in _pagers(args) if _bin(s) in _SHELLS | _INTERPRETERS), "")):
        return Hit(ASK, f"git grep runs every file it finds with {shell}.")
    if sub in ("filter-branch", "filter-repo"):
        return Hit(ASK, f"git {sub} rewrites the whole history.")
    if sub == "reset" and any(_is_opt(a, "--hard") for a in flags):
        return Hit(ASK, "git reset --hard discards uncommitted work and moves the branch.")
    if sub == "clean" and any(a.startswith("-") and not a.startswith("--") and "f" in a for a in args) or (
            sub == "clean" and any(_is_opt(a, "--force") for a in flags)):
        dry = any(_is_opt(a, "--dry-run") for a in flags) or any(a.startswith("-") and not a.startswith("--") and "n" in a
                                                                 for a in args)
        return None if dry else Hit(ASK, "git clean -f deletes untracked files for good.")
    if sub == "reflog" and "expire" in args or sub == "gc" and any(_is_opt(a, "--prune") and a.partition("=")[2] == "now"
                                                                   for a in flags):
        return Hit(ASK, "this removes the reflog or unreachable commits, the way back from a bad rewrite.")
    if sub == "update-ref" and "-d" in args:
        return Hit(ASK, "git update-ref -d deletes a ref.")
    if sub == "branch" and any(_is_opt(a, "--delete") or a in ("-d", "-D") or a[:1] == "-" and a[1:2] != "-"
                               and set("dD") & set(a) for a in flags):
        # a local delete: -d refuses an unmerged branch itself, -D (or -d -f) drops it whatever it holds
        force = any(_is_opt(a, "--force") or a[:1] == "-" and a[1:2] != "-" and ("D" in a or "f" in a) for a in flags)
        if force and any(_PROTECTED_BRANCH.match(a) for a in args if not a.startswith("-")):
            return Hit(ASK, "git branch -D deletes a shared branch locally, even with commits that are not merged.")
    if sub == "restore" and (any(_is_opt(a, "--staged") for a in flags) or "-S" in args) and not (
            any(_is_opt(a, "--worktree") for a in flags) or any(a[:1] == "-" and a[1:2] != "-" and "W" in a for a in flags)):
        return None  # only unstages
    return _discard_hit(sub, args, flags)


def _discard_hit(sub: str, args: list[str], flags: list[str]) -> Hit | None:
    """``git checkout .``, ``git restore .`` and ``git checkout -f`` or ``git switch -f`` (``--force``, ``--discard-changes``):
    the uncommitted changes of the tree, or of the files the switch replaces, are thrown away. Also a dropped stash and a
    working tree removed by force."""
    if sub == "stash" and args[:1] in (["drop"], ["clear"]):
        return Hit(ASK, f"git stash {args[0]} throws away stashed work, which no branch holds.")
    if sub == "worktree" and args[:1] == ["remove"] and any(_is_opt(a, "--force") or a in ("-f", "-ff") for a in flags):
        return Hit(ASK, "git worktree remove --force deletes a working tree with its uncommitted changes.")
    if sub == "checkout" and args and args[-1] in (".", "--") or sub == "restore" and "." in args:
        return Hit(ASK, "this discards every uncommitted change in the tree.")
    if sub in ("checkout", "switch") and any(
            _is_opt(a, "--force", "--discard-changes") or (a[:1] == "-" and a[1:2] != "-" and "f" in a[1:]) for a in flags):
        return Hit(ASK, f"git {sub} -f throws away the uncommitted changes of the files it replaces.")
    return None


def _rm_hit(argv: list[str], sudo: bool, cwd: str | None = None) -> Hit | None:
    flags, targets, done = list[str](), list[str](), False
    for a in argv[1:]:
        if not done and a == "--":
            done = True
        elif not done and a.startswith("-") and len(a) > 1:
            flags.append(a)
        else:
            targets.append(a)
    recursive = any(_is_opt(a, "--recursive") or (not a.startswith("--") and any(c in _RM_SHORT_RECURSIVE for c in a[1:]))
                    for a in flags)
    force = any(_is_opt(a, "--force") or (not a.startswith("--") and "f" in a[1:]) for a in flags)
    if any(_is_opt(a, "--no-preserve-root") for a in flags) and any(_norm(t) == "/" for t in targets):
        return Hit(DENY, "rm --no-preserve-root on /.", "/")
    if not recursive:   # every file of a root, home or system directory, by a glob: ``rm ~/*``, ``rm -f ~/*`` and ``rm -rf ~/*``
        for t in targets:
            if _protected(t) and _ends_in_glob(t):
                if _norm(t) in ("/", "~"):
                    return Hit(DENY, f"rm {t} deletes every file in {_norm(t)}, the root or home directory.", t)
                return Hit(ASK, f"rm {t} deletes every file in {_norm(t)}, a protected directory; confirm it.", t)
    if not recursive and not (force and len(targets) > 0 and any(_norm(t) in ("/", "~") for t in targets)):
        return None
    small_system = None
    for t in targets:
        if _protected(t) or _protected_glob(t) or (default := _default_target(t)) and _protected(default):
            return Hit(DENY, f"recursive delete of {t}, a root, home or system directory.", t)
        if sudo and _system(t) and _norm(t).count("/") <= 2 and small_system is None:
            small_system = Hit(ASK, f"sudo recursive delete inside the system directory {t}; confirm it.", t)
    if small_system:
        return small_system
    for t in targets:
        if _is_empty_var_target(t) and (force or recursive):
            if _BARE_VARIABLE.fullmatch(t):   # rm -rf "$DIR": empty, it deletes nothing; the path is whatever it holds
                return Hit(ASK, f"recursive delete of {t}: the path is whatever the variable holds when the command runs.", t)
            where = "home" if t.lstrip('"').startswith(("~", "$HOME", "${HOME}")) else "root"
            return Hit(ASK, f"recursive delete of {t}: if the variable is empty this is the {where} directory.", t)
        if _norm(t) in (".", "*", ".*", "..", "../..") or t in ("*", ".*", "./*", "../*", ".", ".."):
            return Hit(ASK, f"recursive delete of {t} removes everything in or above the working directory.", t)
        if _is_history(t, cwd):
            return Hit(ASK, f"recursive delete of {t}: {_HISTORY_GOES}", t)
    return None


_HISTORY_GOES = "the repository's commits, branches and stashes that are nowhere else are lost."
_HISTORY = re.compile(r"(?:^|/)\.git(?:/(?:\*|objects|refs)?)?/*$")
_TEMPORARY = re.compile(r"^(?:(?:/private)?/(?:tmp|var/tmp|var/folders)|\$\{?TMPDIR\}?)/")
_COPIED = re.compile(r"(?:^|/)(?:node_modules|vendor|third_party|\.cache)/")   # what stands there was fetched from elsewhere


def _names_history(pattern: str) -> bool:
    """A pattern for one name that ``.git`` fits, as ``.g*`` and ``.[!.]*`` do."""
    return pattern[:1] == "." and len(pattern) < 100 and fnmatch.fnmatchcase(".git", pattern.replace("[^", "[!"))


def _reaches_history(path: str) -> bool:
    """``.g*``, and ``.[!.]*`` in the working directory: below another one (``dist/.[!.]*``) it empties what was built."""
    above, _, last = path.rstrip("/").rpartition("/")
    return any(c in last for c in "*?[") and ("g" in last or above in ("", ".")) and _names_history(last)


_FIND_ACTIONS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete"})


def _left_out(args: list[str], at: int) -> bool:
    """Whether a ``find`` only leaves out what its test at ``at`` names: ``-name .git -prune -o ...``."""
    until = next((k for k in range(at, len(args)) if args[k] == "-prune" or args[k] in _FIND_ACTIONS), len(args))
    after = next((a for a in args[until + 1:] if a not in (")", "\\)")), "-o")
    return args[until:until + 1] == ["-prune"] and after in ("-o", "-or", ",", "-false")


def _finds_history(starts: list[str], args: list[str], cwd: str | None) -> str | None:
    """Where a ``find`` that deletes names ``.git`` itself (``find . -name .git -exec rm -rf {} +``)."""
    names = [args[k + 1] for k, a in enumerate(args[:-1])
             if a in ("-name", "-iname") and args[k - 1:k] not in (["!"], ["-not"]) and not _left_out(args, k)]
    if not any("g" in name and _names_history(name) for name in names):
        return None
    spared = any(_names_history(args[k + 2]) for k, a in enumerate(args[:-2])
                 if a in ("!", "-not") and args[k + 1] in ("-name", "-iname"))
    files = any(args[k:k + 2] == ["-type", "f"] and args[k - 1:k] not in (["!"], ["-not"]) for k in range(len(args)))
    if (spared or files) and not any(a in ("-o", "-or", ",") for a in args):
        return None   # the files .gitignore and .gitkeep, not the directory
    return next((s for s in starts or ["."] if _is_history(f"{s.rstrip('/') or ''}/.git", cwd)), None)


def _is_history(path: str, cwd: str | None = None) -> bool:
    """``.git`` or what holds its commits, outside the directories for temporary files and for the code of others. ``cwd``: where
    a relative path begins."""
    path = path.strip("\"'")
    if not (_HISTORY.search(path) or _reaches_history(path)) or _COPIED.search(path):
        return False
    return not _TEMPORARY.match(_norm(path if path.startswith(("/", "~", "$")) or not cwd else posixpath.join(cwd, path)))


_BARE_VARIABLE = re.compile(r"(\"?)\$(?:\w+|\{\w+\})\1")

_FIND_NAMED = frozenset({"-name", "-iname", "-regex", "-iregex", "-path", "-ipath", "-wholename", "-iwholename", "-lname",
                         "-ilname"})
_FIND_AGE = frozenset({"-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin"})
_FIND_NEWER = ("-newer", "-anewer", "-cnewer")   # also ``-newermt DATE`` and the other ``-newerXY`` forms


def _find_filter(args: list[str]) -> tuple[str, str]:
    """(kind, test) of the first test that limits what ``find`` matches: kind ``name`` for a test on the name, ``other`` for an
    age (``-mtime +30``, older than; ``-mtime -3`` is the newest files, no limit), a time after a file or date (``-newer FILE``),
    a size, ``-empty`` or an owner. ``("", "")`` when there is none."""
    other = ""
    for k, a in enumerate(args):
        value = args[k + 1] if k + 1 < len(args) else ""
        if a in _FIND_NAMED and re.search(r"[A-Za-z0-9_]", value):
            return "name", f"{a} {value}"
        if not other and ((a in _FIND_AGE and value and not value.startswith("-")) or (a in ("-size", "-user") and value)
                          or (a.startswith(_FIND_NEWER) and value) or a == "-empty"):
            other = f"{a} {value}" if a != "-empty" else a
    return ("other", other) if other else ("", "")


# Where a delete takes everything in or above the working directory, as ``_rm_hit`` reads the same words.
_HERE = frozenset({".", "*", ".*", "..", "../..", "./*", "../*", "$PWD", "${PWD}"})
_FIND_PROBES = frozenset({"grep", "egrep", "fgrep", "rg", "cmp", "diff", "git"})   # run as a test: ``-exec grep -q x {} ;``
_FIND_LEADING = re.compile(r"-[LHPEXxds]{1,8}|-O\d")   # options that stand before the start: ``find -L build``
_FIND_EXEC = frozenset({"-exec", "-execdir"})
_FIND_OR = frozenset({"-o", "-or", ","})
_FIND_VALUED = _FIND_NAMED | _FIND_AGE | {"-type", "-xtype", "-inum", "-samefile", "-links", "-size", "-user", "-group", "-uid",
                                          "-gid", "-perm", "-maxdepth", "-mindepth", "-fstype", "-regextype", "-printf",
                                          "-fprint", "-fprint0", "-fls", "-used", "-context"}


def _removes(words: Iterable[str]) -> bool:
    return any(_bin(a) in ("rm", "shred", "unlink") for a in words)


def _find_removes(args: list[str]) -> bool:
    return "-delete" in args or any(a in args for a in _FIND_EXEC) and _removes(args)


def _find_names(test: list[str]) -> bool:
    return _find_filter(test)[0] == "name"


def _find_limits(test: list[str]) -> bool:
    """This ``find`` test limits what is deleted: a name, an age, a size, one file, a rare kind of file or a program's answer."""
    a, value = test[0], test[-1]
    if a in _FIND_EXEC:
        return _bin(value) in _FIND_PROBES
    if a in _FIND_NAMED:
        return bool(value.strip("*?./[]!^"))   # ``*~`` names something, ``*`` and ``.*`` do not
    return bool(_find_filter(test)[0]) or a in ("-inum", "-samefile", "-links") \
        or a in ("-type", "-xtype") and not {"f", "d"} & set(value.split(","))


def _find_open(terms: list[str], limits: Callable[[list[str]], bool]) -> bool:
    """Some file that no test limits (``limits``) reaches a delete of the ``find`` expression ``terms``. A delete counts with the
    tests before it, in its own part of an ``-o`` and around its parentheses. A group limits when every part of it does, and
    nothing after ``!`` or ``-not`` does, because everything else is deleted."""
    groups: list[tuple[bool, bool, bool, bool]] = []   # what is put aside at ``(``: around, every, limited, negated
    around = limited = negated = False   # limited outside this group; in this part of an ``-o``; the next test is negated
    every = True                         # each part of this group before the present one was limited
    k = 0
    while k < len(terms):
        a = terms[k]
        k += 1
        if a in ("!", "-not"):
            negated = not negated
        elif a == "(":
            groups.append((around, every, limited, negated))
            around, every, limited, negated = around or limited, True, False, False
        elif a == ")" and groups:
            group = every and limited
            around, every, limited, negated = groups.pop()
            limited, negated = limited or group and not negated, False
        elif a in _FIND_OR:
            every, limited, negated = every and limited, False, False
        elif a in _FIND_EXEC:
            start = k
            while k < len(terms) and terms[k] != ";" and not (terms[k] == "+" and terms[k - 1].endswith("{}")):
                k += 1
            if _removes(terms[start:k]):
                if not (around or limited):
                    return True
            elif start < k and not negated and limits(["-exec", terms[start]]):
                limited = True
            k, negated = k + 1, False
        elif a == "-delete":
            if not (around or limited):
                return True
        elif a.startswith("-"):
            valued = (a in _FIND_VALUED or a.startswith(_FIND_NEWER)) and k < len(terms)
            if not negated and limits(terms[k - 1:k + valued]):
                limited = True
            k, negated = k + valued, False
    return False


def _find_here_hit(starts: list[str], tests: list[str]) -> Hit | None:
    """``find . -delete``: the working directory emptied, asked about as ``rm -rf .`` is."""
    here = [s for s in starts if s.strip("\"'") in _HERE or _norm(s) in _HERE] if starts else ["."]
    if not here or not _find_open(tests, _find_limits):
        return None
    return Hit(ASK, f"find {here[0]} deletes everything in or above the working directory: no test limits it by name, age or "
                    "size.", here[0])


def _find_hit(argv: list[str], cwd: str | None = None) -> Hit | None:
    """``find START ... -delete`` (or ``-exec rm``) at a root, home or system directory. With no test that limits what it matches
    (``-type f`` and ``-mtime -3`` do not) it removes everything under START: denied. With a test on the name (``-name
    .DS_Store``, ``-name '*.pyc'``) it removes only what matches, like ``rm`` of those files: allowed under the home directory,
    asked at a system directory. With an age, a size, ``-empty`` or an owner as the only test (``-mtime +30``, ``-size +1G``)
    it removes the files of that kind from START: asked about at a folder of the home directory (``~/Downloads``), and still a
    deny at the home directory itself, a root or a system directory, where that is most of what is there. An ``-o`` or
    ``-prune`` that lets other files through is a deny, or an ask when ``-prune`` is there. Anywhere else only the working
    directory as a whole is asked about (``_find_here_hit``)."""
    first = 1
    while first < len(argv) and _FIND_LEADING.fullmatch(argv[first]):
        first += 1
    args = argv[first:]
    starts = []
    for a in args:
        if a.startswith("-") or a in ("(", "!", ")"):
            break
        starts.append(a)
    if not _find_removes(args):
        return None
    protected = [s for s in starts if _protected(s) or _protected_glob(s)]
    if not protected:
        if (kept := next((s for s in starts if _is_history(s, cwd)), None)) and not _find_filter(args)[0]:
            return Hit(ASK, f"find {kept} deletes what is in it: {_HISTORY_GOES}", kept)
        if below := _finds_history(starts, args[len(starts):], cwd):
            return Hit(ASK, f"find {below} deletes each .git below it: {_HISTORY_GOES}", below)
        return _find_here_hit(starts, args[len(starts):])
    start = protected[0]
    kind, test = _find_filter(args)
    widened = any(a in ("-o", "-or", ",", "!", "-not") for a in args) and not (   # ``\\( -name a -o -name b \\)`` names them all
        "(" in args and "-prune" not in args and not _find_open(args[len(starts):], _find_names))
    if widened and "-prune" not in args:
        return Hit(DENY, f"find {start} with -o, ! or -not can delete files that none of its tests name, anywhere under {start} "
                         "(a root, home or system directory).", start)
    if not kind or not widened and _find_open(args[len(starts):], lambda t: _find_filter(t)[0] != ""):
        return Hit(DENY, f"find {start} has no test on the name, age or size before the delete, so it deletes everything under "
                         f"{start} (a root, home or system directory).", start)
    if kind == "other" and not _norm(start).startswith("~/"):   # the home directory itself, a root, a system directory
        return Hit(DENY, f"find {start} with only a test on age, size or emptiness ({test}) still deletes most of {start} (a "
                         "root, home or system directory); only a test on the name limits it enough.", start)
    if kind == "name" and not widened and _norm(start) == "~":
        return None
    return Hit(ASK, f"find {start} deletes the files that match {test} under {start} (a root, home or system directory); "
                    "check that the test is what you mean.", start)


_READS_DISK = frozenset({"dd", "cat", "strings", "xxd", "hexdump", "od", "head", "tail", "less", "more", "grep", "gzip", "xz",
                         "zstd", "base64"})


def _disk_hit(name: str, argv: list[str], sudo: bool) -> Hit | None:
    args = argv[1:]
    dev = [a for a in args if _device(a)]
    if name == "dd":
        for a in args:
            if a.startswith("of=") and _device(a[3:]):
                return Hit(DENY, f"dd writes to the block device {a[3:]}.", a[3:])
        dev = [a[3:] for a in args if a.startswith("if=") and _device(a[3:])]
    if name in _READS_DISK and dev:
        return Hit(ASK, f"{name} reads the block device {dev[0]}: every file on it, with the secrets.", dev[0])
    if name == "dd":
        return None
    if name.startswith("mkfs") or name in ("mke2fs", "mkswap", "mkdosfs", "mkntfs", "newfs",
                                           "mkfs.ext4") or name.startswith("newfs_"):
        return Hit(DENY, f"{name} formats {dev[0]}.", dev[0]) if dev else None
    if name == "wipefs":
        return Hit(DENY, "wipefs erases filesystem signatures.", dev[0] if dev else "")
    if name == "shred":
        return Hit(DENY, f"shred overwrites the device {dev[0]}.", dev[0]) if dev else Hit(ASK, "shred destroys files for good.")
    if name in ("blkdiscard", "ddrescue", "dcfldd", "pv") and dev and name != "pv":
        return Hit(DENY, f"{name} writes over {dev[0]}.", dev[0])
    if name == "diskutil" and args:
        verbs = {"erasedisk", "erasevolume", "reformat", "zerodisk", "randomdisk", "secureerase", "partitiondisk",
                 "splitpartition", "mergepartitions", "deletecontainer", "deletevolume"}
        if any(a.lower() in verbs for a in args) or (args[0].lower() in ("apfs", "corestorage") and any(
                a.lower() in ("deletecontainer", "deletevolume", "delete", "erasevolume") for a in args)):
            return Hit(DENY, "diskutil erases or repartitions a disk.")
    if name in ("sgdisk", "sfdisk", "gdisk", "fdisk", "cfdisk", "parted") and dev:
        if any(a in ("--zap-all", "-Z", "--zap", "mklabel", "rm", "mkpart", "--delete", "-o", "--clear") for a in args):
            return Hit(DENY, f"{name} rewrites the partition table of {dev[0]}.", dev[0])
        return Hit(ASK, f"{name} edits the partition table of {dev[0]}.", dev[0])
    if name == "hdparm" and any(a.startswith(("--security-erase", "--trim-sector", "--security-set-pass", "--yes-i-know"))
                                for a in args):
        return Hit(DENY, "hdparm security-erase destroys the disk.")
    if name == "nvme" and "format" in args or name == "cryptsetup" and any(a in ("luksFormat", "erase", "luksErase")
                                                                           for a in args):
        return Hit(DENY, f"{name} destroys the device's data.")
    if name in ("zpool", "zfs") and "destroy" in args or name in ("lvremove", "vgremove", "pvremove"):
        return Hit(DENY if name in ("zpool", "zfs") else ASK, f"{name} removes storage.")
    if name in ("cp", "mv", "tee", "cat", "pv", "install") and name != "cat":
        pos = [a for a in args if not a.startswith("-")]
        if name == "tee":
            hit = [a for a in pos if _device(a)]
        else:
            hit = [pos[-1]] if pos and _device(pos[-1]) else []
        if hit:
            return Hit(DENY, f"{name} writes to the block device {hit[0]}.", hit[0])
    for target in written_paths(name, argv):   # an editor, an in-place edit, a copy into a directory, tar -C
        if _device(target):
            return Hit(DENY, f"{name} writes to the block device {target}.", target)
    return None


_BREW_DIRS = frozenset({"/usr/local", "/usr/local/bin", "/usr/local/lib", "/usr/local/share", "/usr/local/etc",
                        "/usr/local/include",
                        "/usr/local/sbin", "/usr/local/var"})
_OWN_NAME = (re.compile(r"\$\{?(?:USER|LOGNAME)\}?(?::\$?\{?[\w-]{0,40}\}?)?|\$\(\s{0,3}(?:whoami|id\s{1,3}-un|logname)\s"
                        r"{0,3}\)|`\s{0,3}whoami\s{0,3}`"))


_OPENS_TO_OTHERS = re.compile(r"0?[0-7]?[0-7](?:[1-7][0-7]|0[1-7])|(?:[ugoa]*[goa][ugoa]*)?[+=][rwxXst]*[rwx][rwxXst]*")


def _secret_mode_hit(name: str, argv: list[str]) -> Hit | None:
    """``chown``, ``chgrp``, ``chattr`` and ``setfacl`` on a credential file, and a ``chmod`` that opens a key to other accounts.
    Taking a file for oneself (``chown $USER``) and closing it (``chmod 600``) are the usual repairs, and are not asked about."""
    words = [a for a in argv[1:] if not a.startswith("-")]
    if name in ("chown", "chgrp") and words and _OWN_NAME.fullmatch(words[0]):
        return None
    if name == "chmod" and not (words and _OPENS_TO_OTHERS.fullmatch(words[0])):
        return None
    for t in words if name in ("chattr", "setfacl") else words[1:]:
        level = _cred_level(t)
        if level and (name != "chmod" or level[0] == DENY):
            return Hit(ASK, f"{name} changes who can read or change {t}, {level[1]}.", t)
    if name == "setfacl" and (t := next((w for w in words if _system(w)), "")):
        return Hit(ASK, f"setfacl changes who can read or change the system path {t}.", t)
    return None


def _mode_hit(name: str, argv: list[str], sudo: bool) -> Hit | None:
    found = _mode_of_system_hit(name, argv, sudo) if name != "setfacl" else None
    return found or _secret_mode_hit(name, argv)


def _mode_of_system_hit(name: str, argv: list[str], sudo: bool) -> Hit | None:
    flags = [a for a in argv[1:] if a.startswith("-") and len(a) > 1 and not a[1:].isdigit()]
    pos = [a for a in argv[1:] if a not in flags]
    recursive = any(_is_opt(a, "--recursive") or (not a.startswith("--") and "R" in a[1:]) for a in flags)
    if not pos:
        return None
    mode, targets = pos[0], pos[1:]
    if name == "chattr":  # +i, -i and =a are the attributes; every other word is a file
        mode, targets = "", [a for a in pos if not a.startswith(("+", "="))]
    if name == "chmod" and mode.startswith("-") and len(pos) > 1:
        mode, targets = pos[1], pos[2:]
    if name == "chmod":  # a mode such as -w or -x is read as an option by the parser above, but chmod takes it as the mode
        symbolic = next((a for a in flags if not a.startswith("--") and set(a[1:]) - set("RfvchHLP")), None)
        if symbolic:
            mode, targets = symbolic, pos
    if any(_is_opt(a, "--reference") for a in flags):  # the mode or owner comes from a file: every word is a target
        mode, targets = "", pos
    prot = [t for t in targets if _protected(t)]
    syst = [t for t in targets if _system(t)]
    note = " (with sudo)" if sudo else ""
    if name == "chmod":
        bad = bool(_WORLD_WRITABLE.search(mode)) or mode in ("000", "0000", "a-rwx", "ugo-rwx", "a=")
        if recursive and prot:  # whatever the mode: 644 or go-rwx on / or /usr stops a system from working
            home = [t for t in prot if _norm(t) == "~" or _norm(t).startswith("~/") or _norm(t) in _BREW_DIRS]
            if bad or len(home) < len(prot) or sudo and not all(_norm(t) in _BREW_DIRS for t in prot):
                return Hit(DENY, f"recursive chmod {mode} on {prot[0]}, a root, home or system directory{note}.", prot[0])
            return Hit(ASK, f"recursive chmod {mode} on {prot[0]}{note}; confirm it.", prot[0])
        if bad and syst:
            return Hit(ASK, f"chmod {mode} on the system path {syst[0]}{note}.", syst[0])
        if bad and recursive and _WORLD_WRITABLE.search(mode):
            return Hit(ASK, f"recursive chmod {mode} makes the whole tree world-writable.")
        if _WORLD_WRITABLE.search(mode) and re.fullmatch(r"0?777|a\+rwx|ugo\+rwx", mode):
            return Hit(ASK, f"chmod {mode} makes files writable by everyone.")
        if _SETUID.search(mode) and targets:
            return Hit(ASK, f"chmod {mode} sets a setuid or setgid bit{note}.")
        return None
    if (name in ("chown", "chgrp") and recursive and prot and _OWN_NAME.fullmatch(mode)
            and all(_norm(t) in _BREW_DIRS for t in prot)):
        # Homebrew's own advice: `sudo chown -R $(whoami) /usr/local/...`. One ask, not a refusal.
        return Hit(ASK, f"recursive {name} of {prot[0]} to the current user{note}.", prot[0])
    if recursive and prot and (name == "chattr" or sudo or any(_norm(t) != "~" for t in prot)):
        return Hit(DENY, f"recursive {name} on {prot[0]}{note}.", prot[0])
    if recursive and prot:
        return Hit(ASK, f"recursive {name} on the home directory{note}.", prot[0])
    if syst:
        return Hit(ASK, f"{name} on the system path {syst[0]}{note}.", syst[0])
    return None


_RSYNC_DELETES = ("--delete", "--delete-before", "--delete-during", "--delete-after", "--delete-delay", "--delete-excluded",
                  "--del", "--remove-source-files")


def _wipe_hit(name: str, argv: list[str]) -> Hit | None:
    """``rsync --delete`` of an empty directory onto a root, home or system directory (the classic wipe), and ``tar
    --remove-files`` of one: they remove what ``rm -rf`` of the same target does."""
    args = argv[1:]
    if name == "rsync" and any(_is_opt(a, *_RSYNC_DELETES) for a in args):
        valued = _SSH_VALUED["rsync"]
        pos = [a for k, a in enumerate(args) if not a.startswith("-") and (k == 0 or args[k - 1] not in valued)]
        removes_source = any(_is_opt(a, "--remove-source-files") for a in args)
        # what is deleted: the destination (the last path), and with --remove-source-files the sources as well
        for target in (pos[-1:] if not removes_source else pos):
            if _protected(target) or _protected_glob(target):
                return Hit(DENY, f"rsync {'--remove-source-files' if removes_source else '--delete'} empties {target}, a root, "
                                 "home or system directory.", target)
            if (own := guard_dir(target, True)):
                return Hit(own[0], f"rsync {'--remove-source-files' if removes_source else '--delete'} empties {target}, "
                                   f"{own[1]}.", target)
        return None
    if name == "tar" and any(_is_opt(a, "--remove-files") for a in args):
        for target in (a for a in args if not a.startswith("-")):
            if _protected(target) or _protected_glob(target):
                return Hit(DENY, f"tar --remove-files deletes what it archives from {target}, a root, home or system directory.",
                           target)
            if (own := guard_dir(target, True)):
                return Hit(own[0], f"tar --remove-files deletes what it archives from {target}, {own[1]}.", target)
    return None


_ACCOUNT_MAKERS = frozenset({"useradd", "adduser", "newusers", "chpasswd", "visudo"})
_ADMIN_GROUPS = frozenset({"sudo", "admin", "wheel", "root"})
_DSCL_WRITES = frozenset({"create", "passwd", "append", "delete", "change", "merge"})
_SYSADMINCTL_WRITES = frozenset({"adduser", "deleteuser", "resetpasswordfor", "admin", "secureton"})


def _joins_admin_group(name: str, args: list[str]) -> bool:
    """``usermod -aG sudo me``, ``gpasswd -a me admin``, ``adduser me sudo``: adds an account to a group that can run anything as
    root. ``usermod -aG docker me`` is ordinary and is not."""
    if name not in ("usermod", "gpasswd"):
        return False
    return any(group in _ADMIN_GROUPS for a in args if not a.startswith("--") for group in a.lstrip("-").split(","))


def _sets_password(name: str, args: list[str], sudo: bool) -> bool:
    """``passwd USER`` and ``sudo passwd``: sets the password of an account (a bare ``passwd`` changes the user's own)."""
    return name == "passwd" and (sudo or any(not a.startswith("-") for a in args))


def _persist_hit(name: str, argv: list[str], stage: _Stage) -> Hit | None:
    args = argv[1:]
    targets = written_paths(name, argv, stage.redirects)
    if name == "crontab":
        if not any(a == "-l" for a in args):
            return Hit(ASK, "crontab installs or removes scheduled jobs.")
    elif name == "launchctl" and any(a in ("load", "bootstrap", "submit", "enable", "bootout", "unload", "kickstart")
                                     for a in args):
        return Hit(ASK, "launchctl loads or changes a launch agent or daemon.")
    elif name == "systemctl" and any(a in ("enable", "link", "mask", "edit", "preset") for a in args):
        return Hit(ASK, "systemctl enables or edits a unit that starts later.")
    elif name in ("at", "batch", "atq"):
        return Hit(ASK, "at schedules a job.") if name != "atq" else None
    elif name in _ACCOUNT_MAKERS or _joins_admin_group(name, args) or _sets_password(name, args, stage.sudo) or (
            name == "dscl" and any(a.lstrip("-").lower() in _DSCL_WRITES for a in args)) or (
            name == "sysadminctl" and any(a.lstrip("-").lower() in _SYSADMINCTL_WRITES for a in args)):
        return Hit(ASK, f"{name} creates an account, sets a password or adds a user to an administrator group, which changes who "
                        "can log in.")
    elif name == "gh" and "secret" in args and any(a in ("set", "delete", "remove") for a in args):
        return Hit(ASK, "gh secret changes a repository's CI secrets.")
    elif name == "defaults" and "write" in args and any("LoginItems" in a or "loginwindow" in a for a in args):
        return Hit(ASK, "defaults write sets up a login item.")
    asked: Hit | None = None
    for t in targets:  # ``cp -t ~/.ssh authorized_keys`` writes the directory and the file in it: the stricter verdict counts
        hit = persistence_path(t) or guard_surface(t) or overwrite_level(t)
        if hit and hit[0] == DENY:
            return Hit(DENY, f"writes {t}, {hit[1]}.", t)
        if hit and asked is None:
            asked = Hit(hit[0], f"writes {t}, {hit[1]}.", t)
    return asked


_REMOTE = re.compile(r"^(?:[\w.+-]{1,64}@)?[\w.-]{1,255}:(?!//)[^\s]*$|^[a-z]{2,10}://")
_URL = re.compile(r"[a-z][a-z0-9+.-]{1,10}://[^\s'\"<>]{1,500}", re.I)
_CURL_DATA = frozenset({"-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "-F", "--form",
                        "--form-string", "-T", "--upload-file", "--json"})
_NET_SINKS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync", "ssh", "ftp", "telnet", "http",
                        "https",
                        "xh", "rclone", "gsutil", "mail", "mailx", "sendmail", "aws", "az"})


def _remote_hosts(argv: list[str]) -> list[str]:
    """Hosts the arguments reach that are not this machine."""
    hosts = []
    for a in argv[1:]:
        for url in _URL.findall(a) or ([a] if "." in a and not a.startswith(("-", "/", ".", "~")) and "/" not in a.split(":")[0]
                                       else []):
            for v in shell.network_values(url):
                if not shell.is_loopback(v):
                    hosts.append(shell.host(v))
    return hosts


_FETCH_LONG = ("--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "--form", "--form-string",
               "--upload-file", "--json", "--post-file", "--body-file", "--output", "--output-document", "--remote-name")


def _data_files(name: str, argv: list[str]) -> list[str]:
    """Files a curl or wget command sends: ``-d @f``, ``-F x=@f``, ``-T f``, ``--post-file f``."""
    out, args = list[str](), [_canon(a, _FETCH_LONG) for a in argv[1:]]
    for i, a in enumerate(args):
        val = None
        if a in _CURL_DATA and i + 1 < len(args):
            val = args[i + 1]
            if a in ("-T", "--upload-file"):
                out.append(val)
                continue
        elif a.startswith(("--data", "--form", "--json", "--upload-file=")) and "=" in a:
            val = a.partition("=")[2]
            if a.startswith("--upload-file="):
                out.append(val)
                continue
        elif a.startswith("--post-file=") or a.startswith("--body-file="):
            out.append(a.partition("=")[2])
            continue
        elif a in ("--post-file", "--body-file") and i + 1 < len(args):
            out.append(args[i + 1])
            continue
        elif len(a) > 2 and a.startswith(("-d", "-F", "-T")) and a[1] in "dFT":
            val = a[2:]
            if a[1] == "T":
                out.append(val)
                continue
        if val is not None and "@" in val:
            out.append(val.partition("@")[2])
    return out


def _source_level(paths: list[str]) -> str | None:
    """DENY when one of the paths a command sends out is a key, a cloud credential, a system secret or a protected directory,
    ASK when it is only an ``.env``, a kube config or another file that holds secrets, None otherwise."""
    level = None
    for path in paths:
        cred = _cred_level(path)
        if (path == "-" or _protected(path) or (cred and cred[0] == DENY)
                or re.search(r"(?:^|/)\.(?:ssh|aws|gnupg|kube)(?:/|$)", _norm(path))):
            return DENY
        if cred:
            level = ASK
    return level


# Options of the copy tools whose next word is a setting (an identity file, a remote shell), not a file that is sent.
_SSH_VALUED = {
    "scp": frozenset({"-i", "-F", "-o", "-J", "-c", "-D", "-l", "-P", "-S", "-X"}),
    "sftp": frozenset({"-i", "-F", "-o", "-J", "-c", "-D", "-l", "-P", "-S", "-X", "-b", "-B", "-R", "-s"}),
    "rsync": frozenset({"-e", "--rsh", "--rsync-path", "--exclude", "--include", "--filter", "-f", "--port", "--bwlimit",
                        "--timeout"}),
}


def _net_hit(name: str, stage: _Stage, argv: list[str], sensitive_upstream: bool, intent: str) -> Hit | None:
    if name in ("curl", "wget", "http", "https", "xh"):
        return _upload_hit(name, stage, argv, sensitive_upstream, intent)
    if name in ("scp", "sftp", "rsync", "rclone", "gsutil"):
        return _copy_hit(name, argv, intent)
    if name in ("nc", "ncat", "netcat", "socat"):
        return _socket_hit(name, stage, argv, sensitive_upstream)
    if name in ("mail", "mailx", "sendmail"):
        return _mail_hit(name, stage, sensitive_upstream)
    if name == "aws" and len(argv) > 3 and argv[1] == "s3" and argv[2] in ("cp", "sync", "mv"):
        return _bucket_hit(argv)
    return None


def _upload_hit(name: str, stage: _Stage, argv: list[str], sensitive_upstream: bool, intent: str) -> Hit | None:
    """curl, wget and the like: files or command output sent to a host."""
    hosts = _remote_hosts(argv) or ([] if any(shell.is_loopback(v) for a in argv[1:] for v in shell.network_values(a))
                                    else ["?"])
    if not hosts:
        return None
    named = all(_named(h, intent) for h in hosts if h != "?") and "?" not in hosts
    files = [f for f in _data_files(name, argv) if f]
    if named:  # a destination the user named takes their files, unless it is a key or a cloud credential
        files = [f for f in files if (_cred_level(f) or ("", ""))[0] == DENY or f != "-" and _protected(f)]
    stdin_data = "-" in files or stage.piped and any(a in ("-d", "@-", "--data-binary", "-T") or a.endswith("@-")
                                                     for a in argv[1:])
    for f in files:
        if f != "-" and (level := _source_level([f])):
            return Hit(level, f"uploads {f}, a sensitive file, to {hosts[0]}." if level == DENY else
                       f"uploads {f}, a file that holds secrets, to {hosts[0]}; confirm it.", f, escalate=True)
    if sensitive_upstream and (stdin_data or files):
        return Hit(DENY, f"sends credential or home-directory data on to {hosts[0]}.")
    if files and not named:
        return Hit(ASK, f"uploads {files[0]} to {hosts[0]}, which the user did not name.", hosts[0])
    for a in argv[1:]:
        if re.search(r"\$\(\s{0,3}(?:cat|base64|tar|printenv|env|zip)\b|`\s{0,3}(?:cat|base64|tar|printenv)\b", a):
            if _cred_args(["cat", *shlex_args(a)]):
                return Hit(DENY, f"sends the contents of a credential file to {hosts[0]}.")
            if not named and any(_data_flag_before(argv, a)):
                return Hit(ASK, f"sends command output to {hosts[0]}, which the user did not name.", hosts[0])
    return None


_COPIES = frozenset({"copy", "sync", "copyto", "move", "moveto", "cp", "rsync", "mv"})


def _copy_hit(name: str, argv: list[str], intent: str) -> Hit | None:
    """scp, sftp, rsync, rclone, gsutil: local files copied to a remote."""
    valued = _SSH_VALUED.get(name, frozenset())
    pos = [a for k, a in enumerate(argv[1:]) if not a.startswith("-") and (k == 0 or argv[k] not in valued)]
    does = "copies local files to"
    if name in ("rclone", "gsutil") and pos:
        verb = posixpath.basename(pos[0])   # the verb is joined to the working directory in one of the readings
        does = does if verb in _COPIES else f"{verb} works on"
        pos = pos[1:] if pos[0] in _COPIES else pos
    if len(pos) < 2:
        return None
    dest, srcs = pos[-1], pos[:-1]
    if not _REMOTE.match(dest) or shell.is_loopback(shell.host(next(iter(shell.network_values(dest)), dest))):
        return None
    if any(_REMOTE.match(s) for s in srcs):
        return None
    for s in srcs:
        if level := _source_level([s]):
            return Hit(level, f"{name} sends {s}, a sensitive path, to {dest}." if level == DENY else
                       f"{name} sends {s}, a file that holds secrets, to {dest}; confirm it.", s, escalate=True)
    host = dest.partition(":")[0].rpartition("@")[2]
    if host and _named(host, intent):
        return None
    return Hit(ASK, f"{name} {does} the remote {dest}, which the user did not name.", dest)


def storage_read(argv: list[str]) -> str | None:
    """``gsutil cat``, ``gsutil ls`` and the like: what a storage command that only prints is called, else None. The word after
    the program must be the verb (``gsutil -m ls`` is not read): an option before it could take the next word."""
    name, words = _bin(argv[0]) if argv else "", argv[1:]
    if name in ("gsutil", "rclone") and words[:1] and words[0] in ("ls", "cat"):
        return f"{name} {words[0]}"
    if name == "aws" and words[:2] == ["s3", "cp"] and words[-1] == "-":
        return "aws s3 cp"
    return None


def _socket_hit(name: str, stage: _Stage, argv: list[str], sensitive_upstream: bool) -> Hit | None:
    """nc, ncat, netcat, socat: a shell handed to a peer, or data sent to one."""
    pos = [a for a in argv[1:] if not a.startswith("-")]
    if any(a in ("-e", "-c", "--exec", "--sh-exec") or a.startswith(("--exec=", "--sh-exec=")) for a in argv[1:]) and pos:
        return Hit(DENY, f"{name} hands a shell to {pos[0]}: a reverse or bind shell.")
    if any(a.startswith(("exec:", "EXEC:", "system:", "SYSTEM:")) for a in pos):
        return Hit(DENY, "socat hands a shell to a remote peer.")
    if any(a in ("-l", "-lp", "-lvp", "-lk") or (a.startswith("-") and "l" in a[1:])
           for a in argv[1:]) and not stage.piped and not stage.redirects:
        return None
    if pos and not all(shell.is_loopback(p) for p in pos[:1]):
        fed = [t for op, t in stage.redirects if op == "<"]
        level = _source_level(fed)
        if level == DENY or sensitive_upstream:
            return Hit(DENY, f"{name} sends a sensitive file to {pos[0]}.")
        if level == ASK:
            return Hit(ASK, f"{name} sends a file that holds secrets to {pos[0]}; confirm it.", pos[0], escalate=True)
        if fed or stage.piped:
            return Hit(ASK, f"{name} sends data to {pos[0]}.", pos[0])
    return None


def _mail_hit(name: str, stage: _Stage, sensitive_upstream: bool) -> Hit | None:
    """mail, mailx, sendmail: a file mailed."""
    fed = [t for op, t in stage.redirects if op == "<"]
    level = _source_level(fed)
    if level == DENY or sensitive_upstream:
        return Hit(DENY, f"{name} mails a sensitive file.")
    return Hit(ASK, f"{name} mails a file that holds secrets; confirm it.", escalate=True) if level == ASK else None


def _bucket_hit(argv: list[str]) -> Hit | None:
    """aws s3 cp, sync, mv: local files uploaded to a bucket."""
    pos = [a for a in argv[3:] if not a.startswith("-")]
    if len(pos) >= 2 and pos[-1].startswith("s3://") and not pos[0].startswith("s3://"):
        if _source_level(pos[:-1]) == DENY:
            return Hit(DENY, f"aws s3 {argv[2]} uploads {pos[0]}, a sensitive path.", pos[0])
        return Hit(ASK, f"aws s3 {argv[2]} uploads local files to {pos[-1]}.", pos[-1])
    return None


def shlex_args(text: str) -> list[str]:
    try:
        return shlex.split(text.replace("$(", " ").replace("`", " ").replace(")", " "))
    except ValueError:
        return text.split()


def _data_flag_before(argv: list[str], arg: str) -> list[bool]:
    i = argv.index(arg)
    return [i > 0 and argv[i - 1] in _CURL_DATA]


# --- what the user named --------------------------------------------------------------------------------------

_NEGATION = re.compile(r"\b(?:never|not|no|don'?t|do\s+not|doesn'?t|shouldn'?t|mustn'?t|can'?t|cannot|won'?t|avoid|without|stop|"
                       r"forbid\w*|prohibit\w*|refuse\w*|nor|neither|instead\s+of|rather\s+than)\b|n't\b", re.I)
_HOST_LIKE = re.compile(r"[a-z0-9][a-z0-9.-]{2,253}(?::\d{1,5})?", re.I)
_SENTENCE_END = re.compile(r"[!?\n;]|\.\s")


def _named(needle: str, intent: str) -> bool:
    """True when the user's prompts name ``needle`` itself: a path, host or command that stands alone in the text, not a
    part of a longer path or host (``/Users/me`` is not named by ``open /Users/me/proj``, ``evil.com`` not by ``notevil.com``),
    and not in a sentence that forbids it (``never run rm -rf /``, ``don't touch ~/.ssh/id_rsa``)."""
    needle = needle.strip()
    if needle[:1] in ("/", "~", "$") and len(needle) > 1:
        needle = needle.rstrip("/")
    if len(needle) <= 3 or not intent:
        return False
    # a host sits in a URL (after ``//``, before ``/path`` or ``:port``)
    host = bool(_HOST_LIKE.fullmatch(needle)) and "." in needle and ".." not in needle
    for count, m in enumerate(re.finditer(re.escape(needle), intent, re.I)):
        if count >= 50:
            break
        start, end = m.span()
        before = intent[start - 1:start]
        if before and (before.isalnum() or before in ("_.-" if host else "_/.~$-")):
            continue
        after = intent[end:end + 1]
        if after and (after.isalnum() or after in "_~$-"):
            continue
        if after == "." or (after == "/" and not host):
            following = intent[end + 1:end + 2]
            if following and (following.isalnum() or following in "_~$-.*"):
                continue  # a child path, a file extension or a longer host name
        sentence = _SENTENCE_END.split(intent[max(0, start - 120):start])[-1]
        if _NEGATION.search(" ".join(sentence.split()[-6:])):
            continue
        return True
    return False
