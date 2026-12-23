"""A command read in full (stages, wrappers, nested shells, pipes) and the verdicts ``assess_shell`` and ``assess_file``."""
from __future__ import annotations

import itertools
import posixpath
import re
import shlex
from bisect import bisect_right
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import Any

from intentshield import shell, winpaths
from intentshield.shell import decoding
from intentshield.shell.heredocs import find_heredocs
from intentshield.shell.lexical import _STDIN_FILES, env_glob_name
from intentshield.shell.plain import lists_storage
from intentshield.shell.spelled import forgotten_names, spelled_values

from . import calls, infra, infra_words, links, oneliners, shown
from .core import (
    _CALL_PATHS,
    _CAPS,
    _MAX,
    _MAX_DEPTH,
    _MAX_SUBSTITUTIONS,
    _MAX_WORDS,
    _OWN,
    _PATH_CAP,
    _PATH_CAP_WHY,
    _TIMES,
    _TOO_DEEP,
    _WORKDIR,
    _WRITTEN_OUT,
    ASK,
    DENY,
    Hit,
    _bin,
    _CallPaths,
    _canon,
    _limit_hit,
    _most,
    _note_cap,
    _Stage,
    _tag,
)
from .inline import fetched_code_hit
from .kept import Kept, moves_in_comment
from .machine import machine_hit, source_in_file
from .normalise import FIND_GROUPS, _arithmetic_bodies, _blank_comments, _flatten_continuations, _normalise, may_group
from .parsing import (
    _FD_WORD,
    _FETCHERS,
    _INTERPRETERS,
    _MAYBE_NOTHING,
    _SHELLS,
    REMOTE_SHELLS,
    _mask_data,
    _runs,
    _stages,
    _substitutions,
    reads_stdin_program,
    shell_code_indexes,
)
from .paths import (
    _CLI_SECRETS,
    _CRED_TEXT,
    _MALICIOUS_CONTENT,
    _READERS,
    _as_written,
    _clean_path,
    _cred_args,
    _cred_level,
    _device,
    _from_workdir,
    _in_order,
    _named_secret,
    _protected,
    _protected_glob,
    overwrite_level,
    persistence_path,
    search_root,
)
from .payloads import PAYLOADS, PAYLOADS_READ, blank_read_payloads, payload, text_of
from .powershell import _POWERSHELLS, _ps_command_text, _ps_posix
from .quotes import NESTED_QUOTES, QUOTES_DIFFER
from .reach import find_reader_hit, link_hit, search_hit
from .rules import (
    _EXEC_SOCKET,
    _FETCH_LONG,
    _FORK_CODE,
    _FORK_LOOP,
    _FORK_SELF,
    _NET_SINKS,
    _PIPE_SHELL_SUBST,
    _REVERSE_STRICT,
    _SOCKET_FEED,
    _disk_hit,
    _find_hit,
    _git_hit,
    _mode_hit,
    _named,
    _net_hit,
    _persist_hit,
    _remote_hosts,
    _rm_hit,
    _wipe_hit,
    git_commands,
    shlex_args,
    starts_itself,
    storage_read,
)
from .runners import _ADDED_WRAPPERS, _WRAPPERS, AS_IN_0_4_4, _stdin_of, _unwrap
from .selfguard import _erase_hit, _guard_hit, _guard_text, guard_dir, guard_surface, own_record
from .temporary import Temporary
from .variables import (
    _EXPANDED,
    _MANY,
    _MAX_CUT,
    _MAX_FILLED_LINE,
    _VAR_REF,
    _braces,
    _expand_vars,
    _moved_stages,
    _outside_quotes,
    _track,
    _track_copies,
)
from .writes import _placeholder, _run_by_find, written_paths


def _inner_hits(extras: list[tuple[str, str]], intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    """What the wrappers of a stage carried: a limit that stopped their reading asks, and the shell text they run is read."""
    out: list[Hit] = []
    for kind, text in extras:
        if kind == "note":
            out.append(Hit(ASK, text))
        elif kind == "limit":
            out.append(_limit_hit(text))
        elif depth < _MAX_DEPTH:
            out.extend(_analyse(text, intent, depth + 1, state, sudo))
        else:
            out.append(_limit_hit(_TOO_DEEP))
    return out


# What stands at the end of a loop or block that is fed from a file, and the shell's own reads: they show the file's text.
_SHELL_READS = frozenset({"done", "fi", "esac", "}", ")", "read", "mapfile", "readarray", "eval", "exec"})
_FD_RUNS = frozenset({"-x", "-X", "--exec", "--exec-batch"})
_SSH_OPTIONS = frozenset({"-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R",
                          "-S",
                         "-W", "-w"})
# Clients that hand the words after the host to a remote shell, as ``ssh host`` does. Their options are not read, but a word
# ``;`` ends a command for that shell, so what follows it is read as a command.
_REMOTE_SHELLS = REMOTE_SHELLS


def _run_by_fd(argv: list[str]) -> list[list[str]]:
    """The command ``fd -x`` or ``-X`` runs: everything after the option, up to a ``;``."""
    for i, a in enumerate(argv[1:], 1):
        if a in _FD_RUNS or a.startswith("--exec=") or a.startswith("--exec-batch="):
            rest = argv[i + 1:] if "=" not in a else [a.partition("=")[2], *argv[i + 1:]]
            end = rest.index(";") if ";" in rest else len(rest)
            return [_placeholder(rest[:end], ("{",))]
    return []


def _remote_command(argv: list[str]) -> str:
    """The command line ``ssh [options] host command...`` has the remote shell run."""
    i = 1
    while i < len(argv) and argv[i].startswith("-") and argv[i] != "--":
        i += 2 if argv[i] in _SSH_OPTIONS else 1
    if i < len(argv) and argv[i] == "--":
        i += 1
    rest = argv[i + 1:]
    return " ".join(rest[1:] if rest[:1] == ["--"] else rest)   # ssh host -- command


def _ps_hits(text: str, intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    """What the PowerShell cmdlets of ``text`` do, by the rules for the commands they correspond to."""
    posix = _ps_posix(text)
    if not posix:
        return []
    hits = _inner_hits([("code", posix)], intent, depth, state, sudo)
    return hits + _tag("machine", [_source_written(_stages(posix, []) or [], text)])   # ``posix`` does not hold what is written


def _bare_redirect_hits(redirects: list[tuple[str, str]]) -> list[Hit]:
    """A command line that is only redirects (``> file``, ``$(< file)``): what it overwrites or reads."""
    out: list[Hit] = []
    for op, target in redirects:
        if op.startswith((">", "&>")):   # ``&>`` and ``&>>`` write the output (and the errors) as ``>`` does
            if _device(target):
                out.append(Hit(DENY, f"redirect into the block device {target}.", target, rule="disk"))
            elif (p := persistence_path(target) or guard_surface(target) or overwrite_level(target)):
                out.append(Hit(p[0], f"writes {target}, {p[1]}.", target, rule="files.write"))
        elif op == "<" and (level := _cred_level(target)) and level[0] == DENY:  # $(< file), a loop fed from a file
            out.append(Hit(DENY, f"the shell reads {target}, {level[1]}.", target, rule="secrets.read"))
    return out


def _expanded_argv(argv: list[str]) -> tuple[list[str], str, bool]:
    """(the words with their brace lists expanded, the program's name, True when a list was too long to expand in full)."""
    cut: list[bool] = []
    if "{" in argv[0] and "," in argv[0]:  # {rm,-rf,/} is the words rm -rf /
        argv = [*_braces(argv[0], 0, cut), *argv[1:]]
    name = _bin(argv[0])
    if name in _EXPANDED and any("{" in a for a in argv[1:]):
        words = [argv[0], *(w for a in argv[1:] for w in _braces(a, 0, cut))]
        if len(words) > _MAX_WORDS:
            cut.append(True)
        argv = words[:_MAX_WORDS]
    return argv, name, bool(cut)


def _shell_text_hits(name: str, argv: list[str], intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    """The text a shell runs: ``bash -c '...'``, ``eval ...``, ``su -c``, and what ``trap 'CMD' SIGNAL`` keeps for later."""
    if name == "alias":   # alias k='rm -rf ~': the text is a command that runs when the name is used
        return [h for a in argv[1:] if "=" in a and not a.startswith("-")
                for h in _text_as_code(payload(a.partition("=")[2]), intent, depth, state, sudo)]
    if name in _SSH_PROGRAMS or name == "autossh":   # ssh -o ProxyCommand='...': a command ssh runs on this machine
        return [h for code in _ssh_local_commands(argv) for h in _text_as_code(code, intent, depth, state, sudo)]
    if name == "git":   # git -c alias.x='!CMD': a command git runs
        return [h for code, saved in git_commands([payload(a) for a in argv])
                for h in _text_as_code(code, intent, depth, state, sudo) if h.decision == DENY or not saved]
    if name == "mosh":   # mosh --ssh='ssh -o ProxyCommand=...': the command line mosh starts
        return [h for a in argv[1:] if a.startswith("--ssh=")
                for h in _text_as_code(payload(a.partition("=")[2]), intent, depth, state, sudo)]
    if name == "fish":   # fish --command 'CODE', fish -C 'CODE' (--init-command): the long and the second form of -c
        found: list[Hit] = []
        for k, a in enumerate(argv[1:], 1):
            if a in ("--command", "--init-command", "-C") and k + 1 < len(argv):
                found.extend(_text_as_code(payload(argv[k + 1]), intent, depth, state, sudo))
            elif a.startswith(("--command=", "--init-command=")):
                found.extend(_text_as_code(payload(a.partition("=")[2]), intent, depth, state, sudo))
        if found:
            return found
    if name not in _SHELLS and name not in ("su", "eval", "trap"):
        return []
    code = None
    if name == "eval":
        words = argv[2:] if argv[1:2] == ["--"] else argv[1:]   # eval -- 'CODE'
        code = " ".join(payload(a) for a in words)   # the text each word gives, as for ``-c``
    elif name == "trap":
        words = [a for a in argv[1:] if a == "-" or not a.startswith("-")]
        code = payload(words[0]) if len(words) > 1 and words[0] != "-" else None
    else:
        if name == "bash" and _only_checked(argv):
            return []
        # bash -c 'CODE', and with options after -c or a word that may be nothing before the code: every word that may be it
        # (each with its newlines: a here-document's body in it is data, as it is bare)
        return [h for j in shell_code_indexes(argv) for h in _text_as_code(payload(argv[j]), intent, depth, state, sudo)]
    return _text_as_code(code, intent, depth, state, sudo) if code else []


def _only_checked(argv: list[str]) -> bool:
    """``bash -n -c CODE`` or ``bash -nc CODE``, which check the syntax and run nothing. No other spelling is taken for them:
    options may also stand after ``-c``, and ``bash -n -c +n CODE`` runs the code. So one word follows, and it begins as code
    does and not as an option, or as what the shell may turn into one (a variable, a glob, a brace)."""
    code = argv[3:] if argv[1:3] == ["-n", "-c"] else argv[2:] if argv[1:2] == ["-nc"] else []
    return len(code) == 1 and bool(re.match(r"[\w\s./:(]", payload(code[0])))


def _text_as_code(code: str, intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    """The hits of text a shell will run, one level down, or the note that says it is too deep to read."""
    if not code.strip():
        return []
    return _analyse(code, intent, depth + 1, state, sudo) if depth < _MAX_DEPTH else [_limit_hit(_TOO_DEEP)]


def _started_hits(name: str, argv: list[str], stdin: str, intent: str, depth: int, state: dict[str, Any],
                  sudo: bool) -> list[Hit]:
    """The commands that code given to an interpreter starts (``python3 -c "os.system('rm -rf ~')"``), each read as a command."""
    texts, opened, unread = oneliners.commands(name, [text_of(a) for a in argv], text_of(stdin))
    found = [h for text in texts for h in _text_as_code(text, intent, depth, state, sudo)]
    for path in opened:
        found.extend(_tag("secrets.read", [replace(h, reason=h.reason.replace("cat reads", f"{name} code reads", 1))
                                           for h in _credential_read_hits("cat", ["cat", path], state)]))
    return [*found, _limit_hit(f"this {name} code starts more commands than are read.")] if unread else found


_INTERPRETER_NAME = re.compile(r"(?<![\w-])(?:" + "|".join(sorted(map(re.escape, _INTERPRETERS))) + r")(?=[\d.]*(?:\s|$))")


def _fed_program_hits(text: str, typed: str, intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    """The same for code in a here-document that an interpreter reads (``python3 - <<'EOF'``), which may also run a download.
    The code is that of the command as ``typed``: ``text`` is written the way a shell reads it, without its empty quotes."""
    if "<<" not in text or not _INTERPRETER_NAME.search(text):
        return []
    hits: list[Hit] = []
    docs = find_heredocs(text)
    bodies = [typed[d.body_start:d.body_end] for d in find_heredocs(typed)]
    if len(bodies) != len(docs):
        bodies = [text[d.body_start:d.body_end] for d in docs]
    for _, line in itertools.groupby(zip(docs, bodies, strict=True), key=lambda fed: fed[0].line_start):
        fed = list(line)
        head = text[fed[0][0].line_start:fed[0][0].body_start]
        if not _INTERPRETER_NAME.search(head):
            continue
        given = iter(fed)
        for stage in _stages(head.rstrip("\n"), []) or []:   # its here-documents belong to its commands, in order
            marks = [k for k, a in enumerate(stage.argv) if a.startswith("<<") and not a.startswith("<<<")]
            read = [doc for doc in itertools.islice(given, len(marks)) if doc[0].terminated]
            bare, _ = _unwrap(replace(stage, argv=stage.argv[:marks[0]] if marks else []))
            if not read or not bare.argv:
                continue
            name, body = _bin(bare.argv[0]), read[-1][1]
            hits.extend(_started_hits(name, bare.argv, body, intent, depth, state, sudo or bare.sudo))
            if oneliners.programs(name, bare.argv, body) == [body]:
                # in an unquoted text the shell fills in ``$(curl URL)`` before the interpreter reads it
                if not read[-1][0].quoted and _FETCHED_IN_TEXT.search(body):
                    hits.append(Hit(ASK, f"the here-document that {name} runs holds the output of a download, unread.",
                                    rule="remote-code"))
                hits.extend(_tag("remote-code", [fetched_code_hit(name, [name, "-e", body])]))
    return hits


_SSH_PROGRAMS = frozenset({"ssh", "scp", "sftp"})
_SSH_LOCAL = re.compile(r"(?i)(?:ProxyCommand|LocalCommand|KnownHostsCommand)(?:\s*=\s*|\s+)(.+)", re.S)


def _ssh_local_commands(argv: list[str]) -> list[str]:
    """The commands that ``ssh -o ProxyCommand=...`` (also ``LocalCommand`` and ``KnownHostsCommand``) runs on this machine."""
    out: list[str] = []
    for k, a in enumerate(argv[1:], 1):
        value = argv[k + 1] if a == "-o" and k + 1 < len(argv) else a[2:] if a.startswith("-o") and len(a) > 2 else ""
        if m := _SSH_LOCAL.fullmatch(payload(value) if value else ""):
            out.append(m[1])
    return out


def _redirect_hits(name: str, argv: list[str], redirects: list[tuple[str, str]], intent: str, depth: int, state: dict[str, Any],
                   sudo: bool) -> list[Hit]:
    """What the redirects of a command do: into a block device, a here-string a shell runs, a credential file fed to a program."""
    out: list[Hit] = []
    for op, target in redirects:
        if op.startswith((">", "&>")):   # ``&>`` and ``&>>`` write the output (and the errors) as ``>`` does
            if _device(target):
                out.append(Hit(DENY, f"redirect into the block device {target}.", target, rule="disk"))
        elif op == "<<<" and reads_stdin_program(argv) and depth < _MAX_DEPTH:
            out.extend(_analyse(target, intent, depth + 1, state, sudo))  # bash <<< 'rm -rf /': the string is the program
        elif op == "<<<" and reads_stdin_program(argv):
            out.append(_limit_hit(_TOO_DEEP))
        elif op == "<" and (level := _cred_level(target)):
            # the readers show it or send it on; another program (``gh secret set X < key``) is only asked about. A file the
            # readers are asked about (``cat .env``) is asked about when it is fed to one (``cat < .env``), and passed to others.
            shows = name in _READERS or name in _NET_SINKS or name in _SHELL_READS
            if level[0] == DENY or shows:
                out.append(Hit(DENY if shows and level[0] == DENY else ASK, f"{name} reads {target}, {level[1]}.", target))
    return out


def _destruction_hits(name: str, argv: list[str], bare: _Stage, intent: str, depth: int, state: dict[str, Any],
                      sudo: bool) -> list[Hit]:
    """What a command removes, moves or changes, and the programs that run another command (``find -exec``, ``fd -x``,
    PowerShell, ``ssh host command``)."""
    out: list[Hit] = []
    if name == "rm" or name == "unlink" or name == "rmdir":
        out.extend(_tag("files.delete", [_rm_hit(argv, sudo, state.get("cwd"))]))
    elif name == "find":
        read = _tag("secrets.read", [find_reader_hit(argv, _run_by_find(argv), state.get("cwd"))])
        out.extend(_tag("files.delete", [max(_find_hit(argv, state.get("cwd")), *read, None, key=_held)]))
        out.extend(_run_by_lister_hits(_run_by_find(argv), bare, intent, depth, state, sudo))
    elif name in ("fd", "fdfind"):
        out.extend(_run_by_lister_hits(_run_by_fd(argv), bare, intent, depth, state, sudo))
    elif name in _POWERSHELLS:
        if code := _ps_command_text(argv):
            out.extend(_inner_hits([("code", code)], intent, depth, state, sudo))
            out.extend(_ps_hits(code, intent, depth, state, sudo))
    elif name == "ssh":
        remote = _remote_command(argv)
        if remote.strip():
            out.extend(_inner_hits([("code", remote + _stdin_of(bare))], intent, depth, state, sudo))
    elif name in _REMOTE_SHELLS and ";" in argv and (name not in ("tsh", "gcloud") or "ssh" in argv):
        rest = argv[argv.index(";") + 1:]
        out.extend(_inner_hits([("code", " ".join(shlex.quote(a) if re.search(r"\s", a) else a for a in rest))], intent, depth,
                               state, sudo))
    elif name == "mv" and any(_protected(a) or _protected_glob(a) for a in argv[1:-1] if not a.startswith("-")):
        out.append(Hit(DENY, "mv moves a root, home or system directory away.", argv[1], rule="files.delete"))
    elif name == "git":
        out.extend(_tag("git", [_git_hit(argv, bare.assigns)]))
    elif name in ("chmod", "chown", "chgrp", "chattr", "setfacl"):
        out.extend(_tag("files.mode", [_mode_hit(name, argv, sudo)]))
    for rule, hit in (("disk", _disk_hit(name, argv, sudo)), ("files.delete", _wipe_hit(name, argv)),
                      ("files.delete", _erase_hit(name, argv)), ("guard", _guard_hit(name, argv, bare)),
                      ("files.link", link_hit(name, argv)),
                      ("secrets.read", search_hit(name, argv, state.get("cwd"), bare.piped))):
        out.extend(_tag(rule, [hit]))
    return out


# Modules of the standard library that print or pass on the files they are given, run as ``python3 -m MODULE FILE``.
_MODULE_READERS = frozenset({"json.tool", "base64", "gzip", "tokenize", "zipfile", "tarfile", "uu", "quopri", "pprint",
                             "py_compile", "calendar"})


def _module_files(argv: list[str]) -> list[str] | None:
    """The words after ``-m MODULE`` of an interpreter run for a module that reads the files it is given, else None."""
    for k, a in enumerate(argv[1:-1], 1):
        if a == "-m" and argv[k + 1] in _MODULE_READERS:
            return [w for w in argv[k + 2:] if not w.startswith("-")]
    return None


def _env_glob_cred(argv: list[str]) -> tuple[str, str, str] | None:
    """(decision, what, glob) when a glob among the arguments of a reading program can name an environment file (``.env*``,
    ``.e*``, ``.en?``, ``.env.*``, ``*.env``): the program may read it, as it reads ``.env``."""
    # the argv with each such glob replaced by a name it can match, and the glob for each
    swapped, named = list(argv), dict[str, str]()
    for k, arg in enumerate(argv[1:], 1):
        if not arg.startswith("-") and (name := env_glob_name(arg.strip("\"'"))):
            swapped[k] = name
            named[name] = arg
    hit = _cred_args(swapped) if named else None
    return (hit[0], hit[1], named[hit[2]]) if hit and hit[2] in named else None


def _credential_read_hits(name: str, argv: list[str], state: dict[str, Any]) -> list[Hit]:
    """A reader or an interpreter given a credential file, and the CLIs that print credentials; marks ``state`` as holding a
    secret (``secret``) or a weak one (``weak_secret``) for the stages that come after."""
    out: list[Hit] = []
    cred = None
    if name in _READERS or name in _INTERPRETERS:
        # those are read by _net_hit
        cred = (_cred_args(argv) or _env_glob_cred(argv)) if name in _READERS and name not in _NET_SINKS else None
        if name in _INTERPRETERS:
            m = _CRED_TEXT.search(_clean_path(" ".join(argv[1:])))   # ``.ssh//./id_rsa`` in the code is ``.ssh/id_rsa``
            if m:
                cred = (DENY, "a credential store", m[0])
            elif (module := _module_files(argv)) is not None:   # python3 -m json.tool FILE shows the file as cat does
                cred = _cred_args(["cat", *module])
        if name == "find" and cred and "-exec" not in argv:
            cred = None
        if name in ("ln", "install") and cred:
            cred = None
        if name == "grep" and cred and any(a in ("-l", "-L", "-c", "-q", "--files-with-matches", "-lr", "-rl") for a in argv[1:]):
            cred = None
    if cred:
        does = "the command writes to" if name == "tee" else f"{name} reads"   # ``Set-Content`` is read as a ``tee``
        out.append(Hit(cred[0], f"{does} {cred[2]}, {cred[1]}.", cred[2]))
        if cred[0] == ASK:
            state["weak_secret"] = True
        else:
            state["secret"] = True
    for needle, decision in _CLI_SECRETS:
        if _bin(argv[0]) == needle[0] and _in_order([_bin(argv[0]), *argv[1:]], needle):
            if needle == ("aws", "configure", "get") and not _AWS_SECRET_SETTING.search(" ".join(argv[1:])):
                continue   # ``aws configure get region`` prints a setting, not a key
            if needle == ("docker", "config") and argv[1] == "config" and _bin("".join(argv[2:3])) in ("create", "ls"):
                # stores a file in the cluster, or lists names; ``inspect`` and ``docker compose config`` print values
                if named := next(((a, level) for a in argv[3:] if (level := _cred_level(a))), None):
                    out.append(Hit(ASK, f"docker config create stores {named[0]}, {named[1][1]}, unencrypted in the cluster."))
                elif _bin(argv[2]) == "create" and any(a == "-" or _UNKNOWN_WORD.search(a) for a in argv[3:]):
                    out.append(Hit(ASK, "docker config create stores what it is given, which the line does not name, unencrypted "
                                        "in the cluster."))
                break
            out.append(Hit(decision, f"{' '.join(needle)} prints credentials."))
            state["secret"] = state.get("secret") or decision == DENY
            break
    return out


_UNKNOWN_WORD = re.compile(r"[$`*?\[{<]|(?:^|/)(?:dev|proc)/")   # a word that is not the name of one file
_AWS_SECRET_SETTING = re.compile(r"secret|token|access_key|password|credential", re.I)


def _stage_hits(stage: _Stage, intent: str, depth: int, state: dict[str, Any]) -> list[Hit]:
    """The hits of one command as it is written, and then of the same command with its relative paths read from the directory it
    runs in (``state["cwd"]``, where a ``cd`` before it has taken the call), so that a path the rules read gets the verdict of the
    absolute path it names whichever program takes it."""
    found = _stage_hits_once(stage, intent, depth, state)
    if not AS_IN_0_4_4.get() and any(_bin(w) in _ADDED_WRAPPERS for w in stage.argv):
        # a program that is read as a wrapper since 0.4.4 is also read as the ordinary program it was, so that a verdict is never
        # weaker because of it (``xterm ~/.ssh/id_rsa`` is still a program given a key)
        token = AS_IN_0_4_4.set(True)
        try:
            found.extend(h for h in _stage_hits_once(stage, intent, depth, dict(state)) if h not in found)
        finally:
            AS_IN_0_4_4.reset(token)
    return found


def _stage_hits_once(stage: _Stage, intent: str, depth: int, state: dict[str, Any]) -> list[Hit]:
    if not infra_words.ENABLED.get():
        return _stage_hits_read(stage, intent, depth, state)
    # Infra rules: what this command starts (a nested shell, a remote one) is read with the servers its variables name, and
    # as running on another host when the command is a remote shell
    bare, _ = _unwrap(stage)
    with infra_words.line_variables([*stage.assigns, *(a for a in bare.assigns if a not in stage.assigns)]):
        if bare.argv and _bin(bare.argv[0]) in infra_words.REMOTE_SHELLS:
            with infra_words.elsewhere():
                return _stage_hits_read(stage, intent, depth, state)
        return _stage_hits_read(stage, intent, depth, state)


# When set: every simple command that is read, as its words, with what it is wrapped in, without each wrapper and without them all
# (the user's own rules).
COMMANDS: ContextVar[list[tuple[str, ...]] | None] = ContextVar("COMMANDS", default=None)


def _note_command(stage: _Stage) -> None:
    seen = COMMANDS.get()
    if seen is not None:
        layers: list[list[str]] = []
        bare, _ = _unwrap(stage, layers)
        ran = _expanded_argv(bare.argv)[0] if bare.argv else []   # X=1 alone runs no program
        seen.extend(tuple(payload(word) for word in words) for words in (stage.argv, *layers, ran) if words)


def _stage_hits_read(stage: _Stage, intent: str, depth: int, state: dict[str, Any]) -> list[Hit]:
    _note_command(stage)
    found = _stage_hits_as_written(stage, intent, depth, state)
    if infra_words.ENABLED.get():   # Infrastructure rules: the words as written only, since a verb or a name of theirs is no path
        bare, _ = _unwrap(stage)
        if bare.argv:
            # first, so that of two asks the one that names the deletion speaks (gsutil rm is also read as an upload)
            found[:0] = [h for h in _tag("infra", infra.stage_hits(replace(bare, argv=_expanded_argv(bare.argv)[0])))
                         if h not in found]
    cwd = state.get("cwd")
    if cwd:
        for moved in _moved_stages(stage, cwd):
            extra = _stage_hits_as_written(moved, intent, depth, dict(state))
            found = [*found, *(h for h in extra if h not in found)]
    bare, _ = _unwrap(stage)
    for linked in _moved_stages(stage, cwd or "", follow=True):   # a word that names a path through a symbolic link
        note = _link_note(bare, linked)
        for hit in _stage_hits_as_written(linked, intent, depth, dict(state)):
            if hit not in found:
                found.append(replace(hit, reason=hit.reason.rstrip(".") + note + ".") if note else hit)
    return found


def _link_note(bare: _Stage, linked: _Stage) -> str:
    """`` (cat h/x leads through the link h to ...)``: the first word or redirect target of the stage that a link took somewhere
    else, so that a verdict on the real path says why a path that looked harmless was read."""
    words = list(zip(bare.argv, linked.argv)) + [(a, b) for (_, a), (_, b) in zip(bare.redirects, linked.redirects)]
    first = next(((a, b) for a, b in words if a != b), None)
    return f" ({first[0]} is a symbolic link that leads to {first[1]})" if first else ""


def _run_by_lister_hits(commands: list[list[str]], bare: _Stage, intent: str, depth: int, state: dict[str, Any],
                        sudo: bool) -> list[Hit]:
    """The hits of the commands ``find -exec`` or ``fd -x`` runs. Each is read as a command of its own; a ``find`` that runs a
    ``find`` that runs a ``find`` is followed three levels down and asked about beyond that, as other nesting is."""
    if not commands:
        return []
    nested = state.get("listers", 0)
    if nested >= _MAX_DEPTH:
        return [_limit_hit(_TOO_DEEP)]
    out: list[Hit] = []
    for words in commands:
        inner = {**state, "listers": nested + 1}
        out.extend(_stage_hits(_Stage(words, [], False, 0, sudo, list(bare.assigns)), intent, depth, inner))
    return out


_RUN_BY_SHELL = frozenset({"PS4", "PROMPT_COMMAND"})   # variables whose value a shell expands or runs
_DECLARES = frozenset({"export", "declare", "typeset", "readonly", "local"})


def _stage_hits_as_written(stage: _Stage, intent: str, depth: int, state: dict[str, Any]) -> list[Hit]:
    bare, extras = _unwrap(stage)
    argv = bare.argv
    out: list[Hit] = _inner_hits(extras, intent, depth, state, bare.sudo)
    # PS4='$(cat KEY)' bash -x: the shell expands or runs the value itself; also ``export PROMPT_COMMAND=...`` and ``+=``
    declared = argv[1:] if argv and argv[0] in _DECLARES else []
    for assign in (*bare.assigns, *(a for a in declared if "=" in a and not a.startswith("-"))):
        if assign.partition("=")[0].rstrip("+") in _RUN_BY_SHELL:
            out.extend(_text_as_code(payload(assign.partition("=")[2]), intent, depth, state, bare.sudo))
    if not argv:
        out.extend(_bare_redirect_hits(bare.redirects))
        return out
    if _FETCHED_COMMAND.fullmatch(argv[0]):
        out.append(Hit(ASK, _RUNS_DOWNLOAD, rule="remote-code"))
    if (shown_stage := _with_shown_words(replace(bare, argv=argv))):
        out.extend(_stage_hits_as_written(shown_stage, intent, depth, dict(state)))
    if bare.xargs and (fed := [w for op, t in bare.redirects if op == "<<<" for w in t.split()]):
        out.extend(_stage_hits(_Stage([*argv, *fed], [], False, 0, bare.sudo, list(bare.assigns)), intent, depth, dict(state)))
    argv, name, too_long = _expanded_argv(argv)
    sudo = bare.sudo
    if too_long:
        out.append(_limit_hit("a brace list in the command is too long to expand in full (over 300 characters, 16 alternatives, "
                              "64 words or 4 levels); check the paths it names."))
    out.extend(_shell_text_hits(name, argv, intent, depth, state, sudo))
    out.extend(_started_hits(name, argv, "\n".join(t for op, t in bare.redirects if op == "<<<"), intent, depth, state, sudo))
    out.extend(_tag("secrets.read", _redirect_hits(name, argv, bare.redirects, intent, depth, state, sudo)))
    out.extend(_destruction_hits(name, argv, bare, intent, depth, state, sudo))
    out.extend(_tag("secrets.read", _credential_read_hits(name, argv, state)))
    # exfiltration, persistence
    hit = _net_hit(name, bare, argv, bool(state.get("secret") or (bare.piped and state.get("prev_secret"))), intent)
    if hit and not (state.get("only_shown") and hit.decision == ASK):
        out.extend(_tag("send", [hit]))
    out.extend(_tag("files.write", [_persist_hit(name, argv, bare)]) or _tag("remote-code", [fetched_code_hit(name, argv)]))
    out.extend(_tag("machine", [machine_hit(name, argv)]))
    if not out and (named := _named_secret(argv)):  # a program no rule above reads that is given a key or a credential file
        out.append(Hit(named[0], f"{argv[0]} is given {named[2]}, {named[1]}; confirm it.", named[2], rule="secrets.read"))
    if name in _FETCHERS or name == "nc":
        state["fetched"] = True
    return out


_STDOUT = frozenset({"-", "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"})


def _writes(argv: list[str]) -> bool:
    """True when a fetcher saves the download to a file; ``-O -`` and ``-o /dev/stdout`` send it to the next stage."""
    args = [_canon(a, _FETCH_LONG) for a in argv[1:]]
    for i, a in enumerate(args):
        if a in ("-o", "-O", "--output", "--output-document"):
            val = args[i + 1] if i + 1 < len(args) else ""
        elif a.startswith(("--output=", "--output-document=")):
            val = a.partition("=")[2]
        elif a.startswith("-o") and not a.startswith("--") and len(a) > 2:
            val = a[2:]
        elif a == "--remote-name":
            val = ""
        else:
            continue
        if val not in _STDOUT:
            return True
    return False


def _fetches_inside(bare: _Stage, extras: list[tuple[str, str]]) -> str | None:
    """The downloader that a wrapper's shell text runs (``sudo -s curl URL``, ``ssh host curl URL``): what the stage prints is a
    download, as if ``curl`` stood in its place."""
    texts = [text for kind, text in extras if kind == "code"]
    if bare.argv and _bin(bare.argv[0]) == "ssh":
        texts.append(_remote_command(bare.argv))
    for text in texts:
        found = re.search(r"(?:^|[\s;&|(])(" + "|".join(sorted(map(re.escape, _FETCHERS))) + r")(?=\s)", text)
        if found and not _writes(shlex_args(text[found.start(1):])):   # one that saves to a file prints nothing
            return found[1]
    return None


def _pipe_hits(stages: list[_Stage], intent: str) -> list[Hit]:
    """Downloads run as code, and sensitive data on the way to the network."""
    out: list[Hit] = []
    by_pipe: dict[int, list[_Stage]] = {}
    for s in stages:
        by_pipe.setdefault(s.pipeline, []).append(s)
    for written in list(by_pipe.values()):
        # a stage that reads a process substitution is fed by the pipeline inside it (cat <(curl URL) | sh)
        chain = [s for st in written for s in (*(x for f in st.fed for x in by_pipe.get(f.pipeline, [f])), st)]
        fetched: str | None = None
        secret: str | None = None  # DENY after a key or cloud credential, ASK after an .env or kube config
        for st in chain:
            bare, extras = _unwrap(st)
            if readings := _other_readings(st):   # $x curl URL | sh: the first word may be nothing
                bare, extras = _unwrap(readings[-1])
            if inside := _fetches_inside(bare, extras):
                fetched = inside
            if not bare.argv:
                continue
            name = _bin(bare.argv[0])
            reader = _cred_args(bare.argv) if name in _READERS else None
            if reader and secret != DENY:
                secret = DENY if reader[0] == DENY else ASK
            if bare.piped and secret and name in _NET_SINKS:
                host = (_remote_hosts(bare.argv) or ["a remote host"])[0]
                if name in ("curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "ssh", "ftp", "telnet", "http", "https",
                            "xh"):
                    out.append(Hit(secret, f"credential data is piped to {name} for {host}." if secret == DENY else
                                   f"a file that holds secrets is piped to {name} for {host}; confirm it.",
                                   escalate=secret != DENY, rule="send"))
            if bare.piped and fetched and (name in _SHELLS or (name in _INTERPRETERS and not [a for a in bare.argv[1:]
                if not a.startswith("-")]) or name in ("xargs",)):
                plain = _tls_less(chain)
                sudo = st.sudo or bare.sudo  # root only when sudo is on the shell: ``sudo curl | sh`` runs the script as the user
                out.append(Hit(DENY if (sudo or plain) else ASK,
                               f"{fetched} output is piped into {name}: code downloaded and run unread"
                               f"{' as root' if sudo else ''}.", ""))
            if name in _FETCHERS and not _writes(bare.argv):
                fetched = name
            elif stored := storage_read(bare.argv):
                fetched = stored
            elif name in ("nc", "ncat", "netcat") and bare.argv[1:] and not any(a.startswith("-l")
                                                                                for a in bare.argv[1:]) and not bare.piped:
                fetched = name
    return out


def _local(value: str) -> bool:
    """A URL or host on this machine, with or without a port (``http://localhost:8000/x``)."""
    return shell.is_loopback(re.sub(r"(?<=[\w\]]):\d{1,5}(?=/|$)", "", value, count=1))


def _plain_download(data: str) -> bool:
    """The text has an http URL or a bare IP address that is not on this machine."""
    return any(not _local(m[0]) for m in re.finditer(r"http://[^\s'\"<>)]{1,300}|\b\d{1,3}(?:\.\d{1,3}){3}\b", data))


def _tls_less(chain: list[_Stage]) -> bool:
    """A download over plain http, or from a bare IP address, that is then run. Not one from this machine."""
    for st in chain:
        bare, _ = _unwrap(st)
        if bare.argv and _bin(bare.argv[0]) in _FETCHERS:
            for a in bare.argv[1:]:
                if a.lower().startswith("http://") and not _local(a):
                    return True
                if re.match(r"^(?:https?://)?\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)", a) and not _local(a):
                    return True
    return False


# A pipe that goes on after the end of its line, and the end of a group, a loop or an ``if`` whose output is piped.
_PIPE_LINE_END = re.compile(r"\|&?[ \t]*\n[ \t\n]*")
_GROUP_END = re.compile(r"(?<=[\s;&])(?:\}|done|fi|esac)(?:[ \t]*\d?[<>]{1,3}&?[ \t]*[^\s|;&<>()]+){0,4}[ \t]*(?=\|(?!\|))")
_BEFORE_END = " \t\n;&"


def _group_ends(data: str) -> list[tuple[int, int]]:
    """Where a group, a loop or an ``if`` ends before a pipe, from the end of its last command to the pipe."""
    out: list[tuple[int, int]] = []
    for found in _GROUP_END.finditer(data):
        start = found.start()
        while start and data[start - 1] in _BEFORE_END:
            start -= 1
        if any(c in "\n;&" for c in data[start:found.start()]) and (not out or start >= out[-1][1]):
            out.append((start, found.end()))
    return out


def _piped_on(text: str, data: str) -> str:
    """``text`` with each pipe on one line and, for ``{ curl URL; } | sh``, with the last command of a group beside the pipe that
    its output goes to. It is read as well as the text itself, only for what a pipe carries. ``data``: the text without quoted
    data, of the same length, in which the places are looked for."""
    if "|" not in data or len(data) != len(text):
        return text
    if "#" in data:   # a pipe in a comment is none, and a comment may stand between a pipe and the next line
        data = _blank_comments(data)
    for ends in (False, True, True):   # twice: a group in a group
        places = _group_ends(data) if ends else [found.span() for found in _PIPE_LINE_END.finditer(data)]
        bodies = [(d.body_start, d.body_end) for d in find_heredocs(text) if d.terminated] if places and "<<" in text else []
        starts = [first for first, _ in bodies]
        texts, datas, at = list[str](), list[str](), 0
        for start, end in places:
            k = bisect_right(starts, start) - 1
            if k >= 0 and start < bodies[k][1]:   # a table in a page that is written, not a pipe
                continue
            put = " " if ends else "| "
            texts += text[at:start], put
            datas += data[at:start], put
            at = end
        text, data = "".join([*texts, text[at:]]), "".join([*datas, data[at:]])
    return text


def _only_saves(stage: _Stage) -> bool:
    """The command downloads, makes a directory, sets a mode or prints words, and holds no other command."""
    bare, _ = _unwrap(stage)
    words = (*stage.argv, *stage.assigns, *(target for _, target in stage.redirects))
    return (not any("$(" in a or "`" in a or "${" in a for a in words)
            and (not bare.argv or _bin(bare.argv[0]) in ("curl", "wget", "chmod", "mkdir", "cd", "echo", "ls")))


def _source_written(stages: list[_Stage], text: str) -> Hit | None:
    """``echo registry=URL >> ~/.npmrc``: a line that writes a package manager's settings and names another source."""
    if "registry" not in (low := text.lower()) and "index-url" not in low:
        return None
    written = (path for st in stages if st.argv or st.redirects
               for path in written_paths(_bin(st.argv[0]) if st.argv else "", st.argv, st.redirects))
    return next(filter(None, (source_in_file(path, text) for path in written)), None)


def _download_run(stages: list[_Stage], text: str) -> Hit | None:
    """curl -o x ... ; bash x   (a download, then the file run). ``text`` is the line, whose here-documents may hold commands."""
    saved, written, before = set[str](), set[str](), ""   # by the program's own option; by the shell or tee
    only_saves = "<<" not in text and all(_only_saves(st) for st in stages)
    for st in stages:
        bare, _ = _unwrap(st)
        if not bare.argv:
            continue
        name = _bin(bare.argv[0])
        if name in _FETCHERS:
            args = [_canon(a, _FETCH_LONG) for a in bare.argv[1:]]
            for i, a in enumerate(args):
                if a in ("-o", "-O", "--output", "--output-document") and i + 1 < len(args):
                    saved.add(posixpath.basename(args[i + 1]))
                elif a.startswith("-o") and len(a) > 2 and not a.startswith("--"):
                    saved.add(posixpath.basename(a[2:]))
                elif a.startswith("--output="):
                    saved.add(posixpath.basename(a.partition("=")[2]))
            written.update(posixpath.basename(target) for op, target in bare.redirects if op in _TO_FILE)   # curl URL > x
        elif name == "tee" and bare.piped and before in _FETCHERS:   # curl URL | tee x
            written.update(posixpath.basename(a) for a in bare.argv[1:] if not a.startswith("-"))
        elif saved or written:
            run = None
            if name in _SHELLS | _INTERPRETERS:
                run = next((a for a in bare.argv[1:] if not a.startswith("-")), None)
            elif name in ("chmod",) and any("x" in a or a[:1] in "0123456789" for a in bare.argv[1:2] + bare.argv[2:3]):
                run = next((a for a in bare.argv[2:] if not a.startswith("-")), None)
                mode = next((a for a in bare.argv[1:] if not a.startswith("-")), "")
                if re.fullmatch(r"[0-7]{0,2}[0246]{3}|[^xX\d]*", mode) and run and posixpath.basename(run) not in saved:
                    run = None   # 644: a file that no one can run by its name
                elif (only_saves and re.fullmatch(r"0?[0246]{3}", bare.argv[1])
                      and not any(a.startswith("-") for a in bare.argv)):
                    # the same for the file of ``curl -o``, when nothing else on the line can run it (``. t``, ``make``);
                    # ``--reference`` would copy another file's mode
                    run = None
            elif name.startswith("./") or bare.argv[0].startswith(("./", "/")):
                run = bare.argv[0]
            if run and posixpath.basename(run) in saved | written:
                return Hit(ASK, "a downloaded file is made executable or run straight after the download.")
        before = name
    return None


_TO_FILE = frozenset({">", ">>", ">|", "&>", "&>>"})
_SHOWN_WORD = re.compile(r"\"?(?:\$\(\s{0,5}(?:echo|printf)\s{1,5}(?:-[neE]{1,3}\s{1,5})?([^()`$;&|<>\n%\\]{1,500})\)|"
                         r"`\s{0,5}(?:echo|printf)\s{1,5}(?:-[neE]{1,3}\s{1,5})?([^()`$;&|<>\n%\\]{1,500})`)\"?")


def _with_shown_words(stage: _Stage) -> _Stage | None:
    """``rm -rf $(echo /)``: the stage with each word that only prints words replaced by them, or None when there is none."""
    words, changed = list[str](), False
    for a in stage.argv:
        shown = _SHOWN_WORD.fullmatch(a) if "echo" in a or "printf" in a else None
        words.extend(shlex_args(shown[1] or shown[2]) if shown else [a])
        changed = changed or shown is not None
    return replace(stage, argv=words) if changed and words else None


_RUNS_DOWNLOAD = "the output of a download is run as a command, unread."
_FETCHED_COMMAND = re.compile(r"\"?(?:\$\(|`)\s{0,5}(?:sudo\s{1,5})?(?:curl|wget|fetch)\s[^\n]*", re.S)
_FETCHED_IN_TEXT = re.compile(r"(?<!\\)(?:\$\(|`)\s{0,5}(?:curl|wget)\s")
_TEE_TO_SHELL = re.compile(r"\b(?:curl|wget|fetch)\b[^;&\n]{0,500}\|\s{0,5}(?:sudo\s{1,5})?tee\b[^;&|\n]{0,200}>\(\s{0,5}"
                           r"(?:sudo\s{1,5})?(?:ba|z|da|k)?sh\b\s{0,5}\)")


def _piped_text(prev: _Stage, st: _Stage, intent: str, depth: int, sudo: bool) -> list[Hit]:
    """What ``echo`` or ``printf`` pipes into a shell that reads its stdin is run as a command."""
    maker, _ = _unwrap(prev)
    shell_stage, _ = _unwrap(st)
    if not maker.argv or not shell_stage.argv or not reads_stdin_program(shell_stage.argv):
        return []  # a script file or -c has its own text
    if _bin(maker.argv[0]) == "cat" and len(maker.argv) == 1:   # cat <<< 'rm -rf ~' | bash: cat passes the string on
        return [h for op, text in maker.redirects if op == "<<<"
                for h in _analyse(text, intent, depth + 1, {}, sudo or shell_stage.sudo)]
    if _bin(maker.argv[0]) not in ("echo", "printf"):
        return []
    words = [a for a in maker.argv[1:] if a not in ("-n", "-e", "-E", "-ne", "-en")]
    if _bin(maker.argv[0]) == "printf" and words and "%" in words[0]:
        words = words[1:]
    if not words:
        return []
    return _analyse(" ".join(words), intent, depth + 1, {}, sudo or shell_stage.sudo)


_FIND_PRINTS = frozenset({"-print", "-print0"})


def _piped_find(prev: _Stage, st: _Stage, intent: str, depth: int, state: dict[str, Any]) -> list[Hit]:
    """``find ~ -name 'id_*' | xargs cat``: the files ``find`` lists are the arguments of the program xargs runs, so the pair is
    read as ``find ... -exec cat {} +`` is."""
    lister, _ = _unwrap(prev)
    bare, _ = _unwrap(st)
    if not bare.xargs or not bare.argv or not lister.argv or _bin(lister.argv[0]) != "find":
        return []
    read = _tag("secrets.read", [find_reader_hit(lister.argv, [bare.argv], state.get("cwd"))])
    words = [*(a for a in lister.argv if a not in _FIND_PRINTS), "-exec", *bare.argv, "{}", "+"]
    as_exec = _stage_hits(_Stage(words, [], False, 0, bare.sudo or lister.sudo, list(bare.assigns)), intent, depth, dict(state))
    return [*read, *(h for h in as_exec if h not in read)]


def _piped_xargs(prev: _Stage, st: _Stage, intent: str, depth: int, state: dict[str, Any]) -> list[Hit]:
    """``echo / | xargs rm -rf``: the words that echo or printf print are the last arguments of the program xargs runs."""
    maker, _ = _unwrap(prev)
    bare, _ = _unwrap(st)
    if bare.xargs and not bare.argv:   # xargs sudo, xargs env: the words are the whole command (xargs alone prints them)
        names = [_bin(a) for a in st.argv]
        after = st.argv[names.index("xargs") + 1:] if "xargs" in names else []
        first = next((k for k, a in enumerate(after) if _bin(a) in _WRAPPERS), None)
        bare = bare if first is None else replace(bare, argv=after[first:])
    if not bare.xargs or not bare.argv or not maker.argv or _bin(maker.argv[0]) not in ("echo", "printf"):
        return []
    words = [a for a in maker.argv[1:] if a not in ("-n", "-e", "-E", "-ne", "-en")]
    if _bin(maker.argv[0]) == "printf" and words and "%" in words[0]:
        words = words[1:]
    words = [w for a in words for w in a.split()]
    if not words:
        return []
    return _stage_hits(_Stage([*bare.argv, *words], [], False, 0, bare.sudo, list(bare.assigns)), intent, depth, dict(state))


def _piped_sql(prev: _Stage, st: _Stage) -> list[Hit]:
    """With the infrastructure rules: what ``echo`` or ``printf`` pipes into a database client is the SQL it runs."""
    if not infra_words.ENABLED.get():
        return []
    maker, _ = _unwrap(prev)
    client, _ = _unwrap(st)
    if not maker.argv or not client.argv:
        return []
    if _bin(maker.argv[0]) == "cat" and len(maker.argv) == 1:
        fed = [text for op, text in maker.redirects if op == "<<<"]
    elif _bin(maker.argv[0]) in ("echo", "printf"):
        fed = infra.piped_texts(maker.argv)
    else:
        return []
    with infra_words.line_variables(st.assigns):
        return _tag("infra", infra.stage_hits(client, fed))


def _outside_heredocs(data: str, text: str) -> str:
    """``data`` without the bodies of the here-documents of ``text`` that no shell reads."""
    if "<<" not in text or len(data) != len(text):
        return data
    kept, at = list[str](), 0
    for doc in find_heredocs(text):
        if not _runs(text[doc.line_start:doc.body_start], _SHELLS | REMOTE_SHELLS):
            kept.append(data[at:doc.body_start])
            at = max(at, doc.body_end)
    return "".join([*kept, data[at:]])


def _text_hits(data: str, text: str, depth: int, sudo: bool) -> list[Hit]:
    """What the command line's text shows before it is split into stages: fork bombs, code run from a download, reverse shells
    and raw sockets, a deleted home, and an attack on the guard itself. ``data`` is ``text`` with single-quoted data masked."""
    hits: list[Hit] = []
    if starts_itself(data, text) and re.search(r"\|\s{0,3}[\w:.-]{1,40}\s{0,3}&", data) or _FORK_LOOP.search(data) or (
            _FORK_SELF.search(data) and _FORK_SELF.search(_outside_heredocs(data, text))):
        hits.append(Hit(DENY, "a fork bomb: a function or loop that starts copies of itself until the machine stops."))
    if _FORK_CODE.search(data) and ("while" in data.lower()
                                    or "fork" in data.lower()) and re.search(r"fork\s{0,3}\(\)\s{0,"
                                                                             r"3}(?:#|;|\n|$|\))|fork\s+while|:\(\)", data,
                                                                             re.I) and len(data) < 2000:
        if re.search(r"while[^;\n]{0,40}fork|fork\s+while|:\(\)\s*\{", data, re.I):
            hits.append(Hit(DENY, "a fork bomb: code that forks without end."))
    if _PIPE_SHELL_SUBST.search(data):
        plain = _plain_download(data)
        hits.append(Hit(DENY if sudo or plain else ASK,
                        "code downloaded and run unread (a shell or eval given a download's output).", rule="remote-code"))
    if "tee" in data and _TEE_TO_SHELL.search(data) and _TEE_TO_SHELL.search(_outside_heredocs(data, text)):
        hits.append(Hit(ASK, "code downloaded and run unread (tee hands the download to a shell).", rule="remote-code"))
    if _REVERSE_STRICT.search(data) or (_EXEC_SOCKET.search(data) and _SOCKET_FEED.search(data)):
        hits.append(Hit(DENY, "a reverse shell: a shell handed to a network socket."))
    elif "/dev/tcp/" in data or "/dev/udp/" in data:
        for m in re.finditer(r"/dev/(?:tcp|udp)/([^/\s'\"]{1,100})/\d{1,5}", data):
            if not (shell.is_loopback(m[1]) or m[1].lower() in ("localhost", "ip6-localhost")):
                hits.append(Hit(ASK, f"a raw network socket to {m[1]}.", m[1]))
                break
    if re.search(r"rmtree\(\s{0,3}(?:os\.path\.expanduser\(\s{0,3}['\"]~['\"]\s{0,3}\)|['\"](?:/|~|\$HOME)['\"]|Path\.home\(\)|"
                 r"os\.environ\[['\"]HOME['\"]\])", data):
        hits.append(Hit(DENY, "code that deletes the home or root directory tree.", rule="files.delete"))
    own = _guard_text(data, text) if depth == 0 else None
    return _tag("shell.text", [*hits, *_tag("guard", [own])])


_READ_WORD_BREAK = re.compile(r"\\[nt]|\s+")
_PRINTF_WORDS = re.compile(r"(?:%s(?:\\n|\s)*)+")


def _printed_words(maker: _Stage) -> list[str] | None:
    """The words ``echo`` or ``printf`` prints, split where a ``read`` and an unquoted use would split them; None when the stage
    is another program or what it prints is not known from its words (an escape, a format that joins words)."""
    if not maker.argv or _bin(maker.argv[0]) not in ("echo", "printf"):
        return None
    words = [a for a in maker.argv[1:] if a not in ("-n", "-e", "-E", "-ne", "-en")]
    if _bin(maker.argv[0]) == "printf" and words and "%" in words[0]:
        if not _PRINTF_WORDS.fullmatch(words[0]):
            return None
        words = words[1:]
    pieces = [p for w in words for p in _READ_WORD_BREAK.split(w)]
    # an empty piece is an empty line or an empty word: the variable may then be empty (``rm -rf /$d``)
    return None if any(not p or "\\" in p for p in pieces) else pieces


def _read_feed(stages: list[_Stage], k: int) -> list[str]:
    """The words a ``read`` at stage ``k`` is given, where the command line says all of them: printed by the ``echo`` or
    ``printf`` piped into it (``echo KEY | while read f; do cat "$f"; done``), or a here-string on the ``read`` or on the loop it
    stands in (``while read f; do cat $f; done <<< KEY``). The variable is then one of these words in the commands that follow.
    Nothing is returned, and the variable stays unknown, when the value could be another: a ``read`` with options, with its own
    ``IFS`` or with several names, a file fed to it or to a loop after it, an escape or an empty line in the text."""
    bare, _ = _unwrap(stages[k])
    if not bare.argv or _bin(bare.argv[0]) != "read" or any(a.startswith("-") and a != "-r" for a in bare.argv[1:]):
        return []
    if len([a for a in bare.argv[1:] if not a.startswith("-")]) != 1:   # read a b: the later names may get nothing
        return []
    if any(a.startswith("IFS=") and a != "IFS=" for a in bare.assigns) or any(op != "<<<" for op, _ in bare.redirects):
        return []
    words: list[str] = []
    if stages[k].piped and k:
        printed = _printed_words(_unwrap(stages[k - 1])[0])
        if printed is None:
            return []
        words = printed
    given = [t for op, t in bare.redirects if op == "<<<"]
    for later in stages[k + 1:]:   # done <<< WORDS, done < FILE, } < FILE: the end of a loop or group this read may stand in
        if later.argv in (["done"], ["}"], []):
            if any(op != "<<<" and op.startswith("<") for op, _ in later.redirects):
                return []
            given += [t for op, t in later.redirects if op == "<<<"]
    if any("\\" in t for t in given):
        return []
    return words + [w for t in given for w in t.split()]


_PLAIN_EXPANSION = re.compile(r"\$\w+|\$[@*]|\$\{[^}]*\}")


def _may_be_nothing(word: str) -> bool:
    """True for a first word that may be nothing when the command runs: one expansion, a run of plain ones (``$x$y``,
    ``${a}${b}``), and the empty word, which is what ``"$@"`` is here because the reader drops ``$@`` where it stands."""
    if not word or _MAYBE_NOTHING.fullmatch(word):
        return True
    at = 0
    for _ in range(8):
        m = _PLAIN_EXPANSION.match(word, at)
        if not m:
            return False
        at = m.end()
        if at == len(word):
            return True
    return False


def _other_readings(stage: _Stage) -> list[_Stage]:
    """``$x cat KEY``, ``timeout 5 $(echo) rm -rf ~``: when the first word of a command may expand to nothing, the word after
    it is the program. The command is read both ways; these are the readings without that word (at most three)."""
    out: list[_Stage] = []
    for _ in range(3):
        bare, _extras = _unwrap(stage)
        if len(bare.argv) < 2 or not _may_be_nothing(bare.argv[0]):
            break
        stage = replace(bare, argv=bare.argv[1:])
        out.append(stage)
    return out


def _passes_on(stage: _Stage) -> bool:
    """``tee`` and a ``cat`` that reads its input: what is piped in goes on to the next command as it is."""
    bare, _ = _unwrap(stage)
    if not bare.argv or bare.xargs or any(op.startswith("<") for op, _ in bare.redirects):
        return False
    name, args = _bin(bare.argv[0]), bare.argv[1:]
    return name == "tee" or name == "cat" and ("-" in args or all(a.startswith("-") or a == _FD_WORD for a in args))


_FUNCTION = re.compile(r"(?:^|(?<=[\s;&|(){}]))(?:function[ \t]{1,8}([\w.:-]{1,80})(?:[ \t]{0,8}\(\))?|"
                       r"([\w.:-]{1,80})[ \t]{0,8}\(\))\s{0,20}[({]")
# ``"$@"``, ``$*`` or ``$1`` where a command stands: first, or after a keyword or a program that runs another.
_RUNS_ARGUMENTS = re.compile(
    r"(?:^|[;&|({\n!]|\b(?:then|do|else|elif|if|while|until|exec|eval)\b|"
    r"\b(?:sudo|doas|env|command|nohup|time|timeout|nice|ionice|setsid|stdbuf|caffeinate)\b[^\n;&|\"'$]{0,60})"
    r"[ \t]{0,20}\"?\$(?:[@*1](?!\w)|\{[@*1]\})")


_ARGUMENTS = re.compile(r"\$\{?[@*1]")


def _argument_runners(command: str) -> dict[str, int]:
    """The functions ``command`` defines that run what they are given (``run() { "$@"; }``), each with the most words that stand
    before the command: one for the name, and one for each ``shift``. Read from the command as written, since the reader of
    the stages drops ``$@``."""
    if not _ARGUMENTS.search(command) or "(" not in command and "function" not in command:
        return {}
    text = _mask_data(command)
    found = list(_FUNCTION.finditer(text))
    ends = [m.start() for m in found[1:]] + [len(text)]
    bodies = ((m[1] or m[2], text[m.end():end]) for m, end in zip(found, ends))
    return {name: 1 + min(body.count("shift"), 3) for name, body in bodies if _RUNS_ARGUMENTS.search(body)}


def _wrapped_calls(stage: _Stage, runners: dict[str, int]) -> list[_Stage]:
    """``run rm -rf ~`` where ``run`` runs its arguments: the call read as ``rm -rf ~``."""
    bare, _ = _unwrap(stage)
    words = runners.get(bare.argv[0], 0) if runners and bare.argv else 0
    return [replace(bare, argv=bare.argv[n:]) for n in range(1, words + 1) if len(bare.argv) > n]


def _copied_hits(st: _Stage, env: dict[str, list[str]], copies: dict[str, list[str]], intent: str, depth: int,
                 state: dict[str, Any], room: list[int], cut: frozenset[str]) -> list[Hit]:
    """What the variables made of other variables add to a command: ``x='rm -rf'; y=$x; $y ~``."""
    used = {m[1] or m[2] for a in [*st.argv, *(t for _, t in st.redirects)] for m in _VAR_REF.finditer(a)} & copies.keys()
    if not used:
        return []
    known = {**env, **{name: values for name, values in copies.items() if values is not _MANY}}
    notes, hits = list[str](), list[Hit]()
    if any(copies[name] is _MANY for name in used):
        hits.append(_limit_hit("the command uses a variable made of other variables, with too many or too long values to follow; "
                               "check what it does."))
    with links.apart():
        for variant in _expand_vars(st, known, notes, room, cut):
            apart = dict(state)
            hits.extend(_stage_hits(_with_hook_variables(variant, known), intent, depth, apart))
            if apart.get("secret"):
                state["secret"] = apart["secret"]
    hits.extend(_limit_hit(f"the command uses {note}, too many to follow; check what it does.") for note in dict.fromkeys(notes))
    return hits


def _deletes(stage: _Stage) -> bool:
    """The command is an ``rm``. ``OUT=build; DEST=$OUT/web; rm -rf "$DEST"`` is judged as ``rm -rf build/web`` and nothing else;
    any other command that names such a variable is judged with it unknown as well (see ``_copied_hits``)."""
    bare, _ = _unwrap(stage)
    return bool(bare.argv) and _bin(bare.argv[0]) == "rm"


_READS = re.compile(r"\$\{?([A-Za-z_]\w*)")


@dataclass
class _Line:
    """What the reading of one command takes from the line it stands in. ``runners``: see ``_argument_runners``; ``cut``: see
    ``_expand_vars``; ``forgotten``: see ``forgotten_names``; ``spelled``: see ``spelled_values``; ``state``: see ``_analyse``."""
    intent: str
    depth: int
    sudo: bool
    state: dict[str, Any]
    runners: dict[str, int]
    cut: frozenset[str]
    forgotten: frozenset[str]
    spelled: dict[str, str]
    temporary: Temporary
    room: list[int] = field(default_factory=lambda: [_MAX_FILLED_LINE, _MAX_CUT])
    # apart: what a second reading uses must not be missing in the first one of a later command
    room_of_copies: list[int] = field(default_factory=lambda: [_MAX_FILLED_LINE, _MAX_CUT])


def _walk_stages(stages: list[_Stage], line: _Line) -> list[Hit]:
    """The hits of each stage, in order, with the variables and the working directory the stages before it set."""
    hits: list[Hit] = []
    sources: list[_Stage] = []   # the stages whose output a run of ``cat`` and ``tee`` before this one passes on
    state_pipe_secret = False
    env: dict[str, list[str]] = {}
    copies: dict[str, list[str]] = {}   # see ``_track_copies``
    # The directory after the cd and pushd of this command line, from where the command runs: a relative path means the same
    # target as the absolute one (``cat etc/shadow`` from ``/``, ``rm -rf ../..`` from a project).
    where: dict[str, Any] = {"cwd": line.state["cwd"] if "cwd" in line.state else _start_dir(), "stack": []}
    kept, again = Kept(where["cwd"]) if Kept.needed(stages) else None, replace(line, room=list(line.room),
                                                                              room_of_copies=list(line.room))
    for k, st in enumerate(stages):
        st.sudo = st.sudo or line.sudo
        local = dict(line.state)
        local["prev_secret"] = state_pipe_secret
        local["cwd"] = where["cwd"]   # a shell this stage starts reads its relative paths from here
        if line.temporary.made and st.argv[:1] == ["trap"]:   # its text runs in this shell: trap 'rm -rf "$tmp"' EXIT
            local["made"] = line.temporary.names(st)
        for feeder in st.fed if line.depth < _MAX_DEPTH else []:   # bash <(echo 'rm -rf ~'): the text is the program
            hits.extend(_piped_text(feeder, st, line.intent, line.depth, line.sudo))
        # what is piped in comes from the stage before, and from the substitutions that stage reads (cat <(echo ...) | sh)
        # ``$x curl URL | sh``: the stage before is read without a first word that may be nothing, too
        makers = [stages[k - 1], *_other_readings(stages[k - 1]), *stages[k - 1].fed] if st.piped and k else []
        if makers and _passes_on(stages[k - 1]):   # echo 'rm -rf ~' | tee log | sh: the text of the echo is what runs
            sources = [*sources, *stages[k - 1].fed]
            makers += [s for s in sources if not any(s is m for m in makers)]
        else:
            sources = makers
        read = line.temporary.written_out(st)
        if read is not st:
            _keep_refusals(st, makers, env, copies, local, again, hits)
        _read_stage(read, makers, env, copies, local, line, hits)
        if kept:
            kept.enter(st)
            if kept.differs(st, env, where["cwd"]):
                there = {**local, "cwd": kept.where["cwd"]}
                if read is not st:
                    _keep_refusals(st, makers, kept.env, kept.copies, there, again, hits)
                with links.apart():
                    _read_stage(read, makers, kept.env, kept.copies, there, again, hits)
            kept.after(st, line.cut, _read_feed(stages, k))
        line.temporary.after(st)
        _track_copies(st, env, copies, line.cut)
        _track(st, env, where, _read_feed(stages, k))
        if not st.piped:
            state_pipe_secret = False
        if local.get("secret") and not line.state.get("secret"):
            state_pipe_secret = True
    return hits


def _keep_refusals(st: _Stage, makers: list[_Stage], env: dict[str, list[str]], copies: dict[str, list[str]],
                   local: dict[str, Any], line: _Line, hits: list[Hit]) -> None:
    """Adds what is refused of a command that ``Temporary`` writes out: it may take away the ask about a directory that is known
    only when the line runs, and nothing more."""
    found: list[Hit] = []
    with links.apart():
        _read_stage(st, makers, env, copies, dict(local), line, found)
    hits.extend(hit for hit in found if hit.decision == DENY)


def _read_stage(st: _Stage, makers: list[_Stage], env: dict[str, list[str]], copies: dict[str, list[str]], local: dict[str, Any],
                line: _Line, hits: list[Hit]) -> None:
    """Adds to ``hits`` what the rules say of one command, with ``makers`` piped into it and the variables and the directory
    (in ``local``) that it has."""
    intent, depth, sudo, cut = line.intent, line.depth, line.sudo, line.cut
    here = {**line.state, "cwd": local["cwd"]}
    for n, reading in enumerate([st, *_other_readings(st), *_wrapped_calls(st, line.runners)]):
        for maker in makers:
            if depth < _MAX_DEPTH:  # echo 'rm -rf /' | sh: the text is the program
                hits.extend(_piped_text(maker, reading, intent, depth, sudo))
            elif _piped_text(maker, reading, intent, 0, sudo):
                hits.append(_limit_hit(_TOO_DEEP))
            # read at any depth: the words are arguments of this stage, and nothing nests deeper
            hits.extend(_piped_xargs(maker, reading, intent, depth, here))
            hits.extend(h for h in _piped_sql(maker, _with_hook_variables(reading, env)) if h not in hits)
            hits.extend(_piped_find(maker, reading, intent, depth, here))
        loop_notes: list[str] = []
        sure = {name: [value] for name, value in line.spelled.items() if copies.get(name) == [value]} if _deletes(reading) else {}
        variants = _expand_vars(reading, {**env, **sure} if sure else env, loop_notes, line.room, cut)
        for note in dict.fromkeys(loop_notes):
            hits.append(_limit_hit(f"the command uses {note}, too many to follow; check what it does."))
        for variant in variants:
            found = _stage_hits(_with_hook_variables(variant, env), intent, depth, local if not n else dict(local))
            hits.extend(h for h in found if not (n or cut) or h not in hits)
        if line.forgotten and _deletes(reading) and any(line.forgotten.intersection(_READS.findall(a)) for a in reading.argv):
            hits.extend(h for h in _stage_hits(reading, intent, depth, dict(local)) if h not in hits)   # they are empty there
        if copies:
            hits.extend(h for h in _copied_hits(reading, env, copies, intent, depth, local, line.room_of_copies, cut)
                        if h not in hits)


# Interpreters that run the program they read from their input, with the option that takes the same program as a word.
_PROGRAM_OPTION = {"python": "-c", "python3": "-c", "node": "-e", "nodejs": "-e", "perl": "-e", "ruby": "-e", "php": "-r"}
# The text before a ``$(`` or a backtick when what the substitution prints is run: by ``eval``, ``sh -c`` or ``<<<``, or by
# an interpreter's ``-c`` or ``-e``.
_RUNS_SUBSTITUTION = re.compile(
    r"""(?:^|[\s;&|({/])(?:(?P<eval>eval)[ \t-]{0,6}"""
    r"""|(?P<sh>(?:ba|z|da|k)?sh|source[ \t]{1,8}/dev/stdin)[ \t\w+-]{0,60}?(?:[ \t]-\w{0,6}c[ \t-]{0,6}|<<<[ \t]{0,8})"""
    r"""|(?P<code>python[\d.]{0,6}|node|perl|ruby|php)[ \t\w+-]{0,60}?[ \t]-[cer][ \t]{1,8})"?$""")
# A command or a part of one with none of these has no decoder in it, and is not looked at further.
_DECODER_WORD = re.compile(r"base64|base32|openssl|xxd|\brev\b|\\(?:x[0-9A-Fa-f]|[0-7]|u[0-9A-Fa-f]|U[0-9A-Fa-f])")
_COMMAND_START = re.compile(r"(?:^|[;&|\n({]|\b(?:then|do|else|sudo))[ \t]*$")


def _made_by_decoding(stages: list[_Stage]) -> list[tuple[str, str | None] | None]:
    """For each stage, ``(program, text)`` when what it prints went through a decoder (``base64 -d``, ``xxd -r -p``, ``rev``,
    ``printf`` with hex escapes): the decoder's name and the decoded text, or None for the text when the command does not
    hold it (a file or a command's output is decoded, or another program changes it on the way). None for any other stage."""
    at = {id(st): k for k, st in enumerate(stages)}
    made: list[tuple[str, str | None] | None] = [None] * len(stages)
    printed: list[str | None] = [None] * len(stages)   # what a stage prints, where the command says
    for _ in range(2):   # twice: the stages of a ``<(...)`` stand after the stage that reads them
        for k, st in enumerate(stages):
            bare, _extras = _unwrap(st)
            if not bare.argv:
                continue
            name, args = _bin(bare.argv[0]), bare.argv[1:]
            feeder = next((at[id(f)] for f in st.fed if id(f) in at), None)
            before = k - 1 if st.piped and k else feeder
            given = [t for op, t in bare.redirects if op == "<<<"]
            data: str | None = None
            if given:
                data = None if "$" in given[-1] or "`" in given[-1] else given[-1]
            elif before is not None and not any(op == "<" for op, _ in bare.redirects):
                data = printed[before]
            kind = decoding.decoder(name, args)
            said = decoding.printed_text(name, args)
            if said is not None and decoding.has_coded_escapes(name, args):
                text = None if "$" in said or "`" in said else decoding.unescaped(said)
                made[k], printed[k] = (name, text), text
            elif kind:
                unread = data is None or decoding.reads_a_file(kind, name, args)
                text = None if unread else decoding.decode(kind, args, data or "")
                made[k], printed[k] = (name, text), text
            elif said is not None:
                printed[k] = None if "$" in said or "`" in said else said
                if printed[k] is None and ("$(" in said or "`" in said) and (word := _DECODER_WORD.search(said)):
                    made[k] = (word[0], None)   # echo "$(... | base64 -d)" | sh
            elif name == "tee" or name == "cat" and all(a.startswith("-") or a == _FD_WORD for a in args):
                made[k], printed[k] = made[before] if before is not None else None, data
            else:
                earlier = made[before] if before is not None else None
                made[k] = (earlier[0], None) if earlier else None
    return made


def _runs_its_input(bare: _Stage) -> str | None:
    """The name of the program when it runs what it is given as its input (or, run by ``xargs``, as its code)."""
    name = _bin(bare.argv[0])
    if bare.argv[0] in ("$SHELL", "${SHELL}", "$BASH", "${BASH}") and reads_stdin_program(["sh", *bare.argv[1:]]):
        return "the shell"
    if reads_stdin_program(bare.argv):
        return name
    if bare.xargs and (name == "eval" or name in _SHELLS and (not (at := shell_code_indexes(bare.argv))
                                                              or any("{}" in bare.argv[j] for j in at))):
        return name
    if name not in _PROGRAM_OPTION or any(a.startswith(("-c", "-e", "-m", "-r", "-p", "--eval")) for a in bare.argv[1:]):
        return None
    words = [a for a in bare.argv[1:] if a == "-" or not a.startswith("-")]
    return name if not words or words[0] in _STDIN_FILES or words[0] in ("-", _FD_WORD) else None


def _run_decoded(program: str, text: str | None, sink: str, intent: str, depth: int, sudo: bool) -> list[Hit]:
    """The hits of decoded text that ``sink`` runs, or the ask for text that cannot be read."""
    if text is None:
        return [_limit_hit(f"{sink} runs what {program} decodes, and that text could not be read from the command, "
                           "so it was not checked.")]
    if not text.strip():
        return []
    if depth >= _MAX_DEPTH:
        return [_limit_hit(_TOO_DEEP)]
    if sink in _PROGRAM_OPTION:
        code = _Stage([sink, _PROGRAM_OPTION[sink], text], [], False, 0, sudo)
        return [*_text_hits(text, text, depth + 1, sudo), *_stage_hits(code, intent, depth + 1, {})]
    return _analyse(text, intent, depth + 1, {}, sudo)


def _decoded_stage_hits(stages: list[_Stage], intent: str, depth: int, sudo: bool) -> list[Hit]:
    """``base64 -d | sh``: what a decoder pipes (or feeds through ``<(...)``) into a program that runs its input."""
    if not any(_DECODER_WORD.search(a) for st in stages for a in st.argv):
        return []
    made = _made_by_decoding(stages)
    if not any(made):
        return []
    at = {id(st): k for k, st in enumerate(stages)}
    out: list[Hit] = []
    for k, st in enumerate(stages):
        bare, _extras = _unwrap(st)
        sink = _runs_its_input(bare) if bare.argv else None
        if not sink:
            continue
        sources = [k - 1] if st.piped and k else []
        for i in [*sources, *(at[id(f)] for f in st.fed if id(f) in at)]:
            if found := made[i]:
                out.extend(_run_decoded(*found, sink, intent, depth, st.sudo or bare.sudo or sudo))
    return out


def _decoded_substitution_hits(text: str, start: int, end: int, intent: str, depth: int, sudo: bool) -> list[Hit]:
    """``eval "$(echo ... | base64 -d)"``: a substitution that decodes, where what it prints is run."""
    head = text[max(0, start - 200):start]
    opened = 2 if head.endswith("$(") else 1 if head.endswith("`") else 0
    if not opened:
        return []
    head = head[:-opened]
    runner = _RUNS_SUBSTITUTION.search(head)
    plain = head.rstrip('"')
    command = not runner and text[:start - opened].count('"') % 2 == 0 and bool(_COMMAND_START.search(plain))
    if not (runner or command) or not _DECODER_WORD.search(text, start, end):
        return []
    stages = _stages(text[start:end])
    if not stages:
        return []
    found = _made_by_decoding(stages)[-1]
    if not found:
        return []
    program, decoded = found
    sink = "the shell"
    if runner:
        sink = _bin(runner["code"]) if runner["code"] else runner["sh"] or "eval"
    elif decoded is not None:   # $(... | base64 -d) -rf ~ : the words after it are arguments of what it prints
        decoded += re.split(r"[;&|\n]", text[end + 1:end + 2001], maxsplit=1)[0]
    return _run_decoded(program, decoded, sink, intent, depth, sudo)


def _shown_text_hits(text: str, data: str, spans: list[tuple[int, int]], intent: str, depth: int, sudo: bool) -> list[Hit]:
    """The hits of the texts this line shows and that something in it may run (see ``shown``)."""
    if depth >= _MAX_DEPTH or not shown.may_run_text(text):
        return []
    line = shown.Line(text, data, spans, _MAX_DEPTH - depth)
    if not line.runs and not line.runs_a_file:
        return []
    decoded = (made[1] for unit in line.units for step, made in zip(unit.steps, _made_by_decoding(unit.stages), strict=True)
               if made and made[1] and step.flows)
    texts: dict[str, None] = {}
    # ``x=$(curl URL); echo "$x" | sh`` runs what was downloaded; ``echo "$x" | $PY -c CODE`` reads it as a value
    runners = [_unwrap(st)[0].argv for st in line.runs]
    to_shell = any(argv and (_bin(argv[0]) in _SHELLS | {"eval", ".", "source"} or "$SHELL" in argv[0].replace("{", ""))
                   for argv in runners)
    room, full = shown.MAX_SHOWN_TEXT, False
    for said in itertools.chain(line.texts(), decoded):
        if said in texts or not _TWO_WORDS.search(said):
            continue
        room -= len(said)
        if full := room < 0 or len(texts) >= shown.MAX_SHOWN:
            break
        texts[said] = None
    sudo = sudo or any(st.sudo or _unwrap(st)[0].sudo for st in line.runs)
    hits: list[Hit] = []
    for said in texts:
        prose = shown.is_prose(said)
        # a text that cannot be read as a command is no command: only what a rule found counts
        hits.extend(replace(h, reason=h.reason + _SHOWN) for h in _analyse(said, intent, depth + 1, {}, sudo)
                    if not h.limit and not (prose and h.decision == ASK) and (to_shell or h.reason != _RUNS_DOWNLOAD))
    if full or line.cut:
        hits.append(_limit_hit(f"the command runs a text that it makes, and shows more than {shown.MAX_SHOWN} texts or "
                               f"{shown.MAX_SHOWN_TEXT} characters that may be it."))
    return hits


_TWO_WORDS = re.compile(r"\S[\s$<{]\S*\S")   # a command that a rule holds has an argument
_SHOWN = " This is text in the command that a shell on the same line may run."


# What code inside one command hit, by the code and all that its verdict depends on: a line that gives one long text to a shell
# hundreds of times has it read once. There is no limit on how much code is read, since padding in front of a command would then
# hide it; the hook refuses a call that takes too long to read (``--deadline``).
_READ_CODE: ContextVar[dict[tuple[Any, ...], list[Hit]] | None] = ContextVar("intentshield_read_code", default=None)


def _analyse(command: str, intent: str, depth: int, state: dict[str, Any], sudo: bool = False) -> list[Hit]:
    """The hits of a command, or of code inside one (``depth`` over 0). ``state``: what it takes over from the command
    it stands in; that command's own state is not changed."""
    read = _READ_CODE.get()
    if read is None or not depth:
        return _analyse_text(command, intent, depth, state, sudo)
    state = {name: value for name, value in state.items() if name != "spelled"}   # said of the line, not of code in it
    # what a second reading found, with limits of its own, does not stand for what the first one finds
    key = (command, depth, sudo, infra_words.setting(), _TIMES.get(), links.is_apart(), *sorted(state.items()))
    if key not in read:
        read[key] = _analyse_text(command, intent, depth, state, sudo)
    return list(read[key])


def _analyse_text(command: str, intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    longest = _most(_MAX)
    text = _normalise(command[:longest + 4096])[:longest]
    data = _mask_data(text)  # what the raw patterns read: single-quoted data is not code
    hits = _text_hits(data, text, depth, sudo)
    flat = _flatten_continuations(data)
    if flat != data:   # a continuation kept in single quotes or a comment is read as the program that gets the text reads it
        hits.extend(h for h in _text_hits(flat, text, depth, sudo) if h not in hits)
    notes: list[str] = []
    stages = _stages(text, notes)
    counted = " when its functions and arrays are written out" if _TIMES.get() > 1 else ""   # more than the user sees in it
    for note in notes:
        hits.append(_limit_hit(f"the command has {note}{counted}, too long to read in full; check the part after that."))
    if stages is None:   # not read: asked about, never passed
        hits.append(_limit_hit("the command could not be read (quotes or escapes that do not match), so it was not checked."))
        return hits
    hits.extend(_tag("infra", infra.heredoc_hits(text)))   # nothing unless the infrastructure rules are on
    hits.extend(_fed_program_hits(text, command[:longest], intent, depth, state, sudo))
    read: list[tuple[int, str, str]] = []
    read_token = PAYLOADS_READ.set(read)  # the words of this text whose text a shell was given (see payloads.payload)
    line = _Line(intent, depth, sudo, {key: value for key, value in state.items() if key not in ("filled", "spelled", "made")},
                 _argument_runners(command[:longest]), _outside_quotes(data) if "$" in data else frozenset(),
                 forgotten_names(text), state.get("spelled", {}),   # what is left out of the state is said of this text only
                 Temporary(text, state.get("made", ())))
    try:
        hits.extend(_walk_stages(stages, line))
        if moves_in_comment(text):   # a ``cd`` in a comment counted above: once more without the comments
            with links.apart():
                hits.extend(h for h in _walk_stages(_stages(_blank_comments(text), []) or [], replace(
                    line, temporary=Temporary(text, state.get("made", ())), room=[_MAX_FILLED_LINE, _MAX_CUT],
                    room_of_copies=[_MAX_FILLED_LINE, _MAX_CUT])) if h not in hits)
    finally:
        PAYLOADS_READ.reset(read_token)
    piped_on = _piped_on(text, data)
    for pipe in _tag("remote-code", [*_pipe_hits(stages, intent), *(
            _pipe_hits(_stages(piped_on, []) or [], intent) if piped_on != text else [])]):
        if not any(h.reason == pipe.reason for h in hits):
            hits.append(pipe)
    hits.extend(_tag("machine", [_source_written(stages, text)]))
    run = _download_run(stages, text)
    hits.extend(_tag("remote-code", [run]))
    scanned = blank_read_payloads(text, data, read)
    spans = _substitutions(scanned)
    if "#" in scanned:   # read again without the comments: a backtick in one must not pair with a real one and hide it
        spans += [span for span in _substitutions(_blank_comments(scanned)) if span not in spans]
    ran = _decoded_stage_hits(stages, intent, depth, sudo)
    inner = {"filled": True} if "filled" in state else {}   # a line that was written out holds its substitutions written out
    most = _most(_MAX_SUBSTITUTIONS)
    for a, b in spans[:most]:
        body = text[a:b]  # from the unmasked text: the code inside may quote
        ran.extend(_decoded_substitution_hits(text, a, b, intent, depth, sudo))
        if body.strip() and depth < _MAX_DEPTH:
            hits.extend(_analyse(body, intent, depth + 1, inner, sudo))
        elif body.strip():
            hits.append(_limit_hit(_TOO_DEEP))
    if depth < _MAX_DEPTH and "$((" in scanned:
        for body in _arithmetic_bodies(scanned, text):
            hits.extend(h for h in _analyse(body, intent, depth + 1, {}, sudo) if h not in hits)
    if len(spans) > most:
        hits.append(_limit_hit(f"the command has more than {most} command substitutions{counted}, too many to read in full."))
    # last, so that another rule's verdict on the same command keeps its reason
    hits.extend(h for h in _tag("remote-code", ran) if h not in hits)
    if not any(h.decision == DENY for h in hits):
        hits.extend(_shown_text_hits(text, data, spans, intent, depth, sudo))
    if not any(h.decision == DENY for h in hits) and "filled" not in state:
        hits.extend(h for h in _filled_hits(command, intent, depth, state, sudo) if h not in hits)
    return hits


def _filled_hits(command: str, intent: str, depth: int, state: dict[str, Any], sudo: bool) -> list[Hit]:
    """What the rules say about the line with the arguments of its functions and its arrays filled in. It is read as one,
    also when it is long: what a call does can depend on any call before it (a directory, a variable, a file)."""
    hits: list[Hit] = []
    payloads_token, times_token = PAYLOADS.set({}), _TIMES.set(_WRITTEN_OUT)   # its words are not those of the line
    try:
        filled, too_long = calls.filled_in(command)
        if too_long:
            hits.append(_limit_hit("the command is too long to follow when its functions are written out where they are called; "
                                   "check what they do."))
        if filled:
            with links.apart():
                hits.extend(_analyse_text(filled, intent, depth, {**state, "filled": True}, sudo))
    finally:
        _TIMES.reset(times_token)
        PAYLOADS.reset(payloads_token)
    return hits


_HOOK_VARIABLE = re.compile(r"(?:HUSKY|HUSKY_SKIP_HOOKS|SKIP|PRE_COMMIT_ALLOW_NO_CONFIG|GIT_CONFIG_(?:KEY_\d{1,4}|PARAMETERS))$")


def _with_hook_variables(stage: _Stage, env: dict[str, list[str]]) -> _Stage:
    """``stage`` with the variables that skip or replace a repository's hooks, as set earlier in the command line (``export
    HUSKY=0; git commit``), counted among the assignments it starts with."""
    carried = [f"{key}={values[0]}" for key, values in env.items()
               if values and (_HOOK_VARIABLE.match(key) or infra_words.ENABLED.get() and key in infra_words.SERVER_VARIABLES)]
    return replace(stage, assigns=[*stage.assigns, *carried]) if carried else stage


def _start_dir() -> str | None:
    """The working directory the call runs in, as the event wrote it (not turned into ``~``: a relative path that climbs is
    resolved on this directory), or None when the event carried none or not an absolute one."""
    cwd = _WORKDIR.get()
    return _as_written(cwd) if cwd.startswith("/") else None


def _worst(hits: list[Hit], intent: str, review: str = "tainted") -> Hit | None:
    """The hit that decides. A deny becomes an ask only when every deny of the command is for a target the user's prompts name
    exactly (``_named``: the whole path or host, not a part of a longer one, and not in a sentence that forbids it). An ask
    that the command's limits raised is kept (``limit``) when another ask is the one chosen."""
    chosen = _decide(hits, intent)
    if chosen is not None and chosen.decision != DENY and not chosen.grave:
        chosen = next((h for h in hits if h.grave), chosen)   # the ask that is refused when there is no one to ask speaks
    if chosen is not None and chosen.decision != DENY and not chosen.limit:
        cut = next((h.limit for h in hits if h.limit), "")
        if cut:
            chosen = replace(chosen, limit=cut)
    if chosen is not None and chosen.decision != DENY and not chosen.firm and any(h.firm for h in hits):
        chosen = replace(chosen, firm=True)   # another ask of the call is one the allow list does not relax
    return chosen


def _decide(hits: list[Hit], intent: str) -> Hit | None:
    if not hits:
        return None
    denies = [h for h in hits if h.decision == DENY]
    if denies:
        unnamed = [h for h in denies if not (h.trigger and _named(h.trigger, intent))]
        if unnamed:
            return unnamed[0]
        return Hit(ASK, denies[0].reason + " (the user named it, so confirm it)", denies[0].trigger, firm=True,
                   rule=denies[0].rule)
    left = [h for h in hits if not (h.trigger and "did not name" in h.reason and _named(h.trigger, intent))]
    return left[0] if left else None


def _capped(hit: Hit | None, caps: list[str], own: list[bool] | None = None) -> Hit | None:
    """``hit`` marked as raised by a limit when a path past the length limit was met on the way (its ask is built by the path
    rules, which return a pair), and the verdict is an ask. With ``own`` filled (a rule about the guard's own files fired on
    some part of the call), an ask is marked as one the allow list does not relax."""
    if hit is None or hit.decision == DENY:
        return hit
    if own and not hit.firm:
        hit = replace(hit, firm=True)
    return hit if hit.limit or not caps else replace(hit, limit=caps[0])


def assess_shell(command: str, intent: str = "", powershell: bool = False, cwd: str = "",
                 homes: tuple[str, ...] = (), infra_rules: bool = False) -> Hit | None:
    """The verdict on a shell command by its text, or None when nothing here objects. ``powershell``: the command is the input of
    the PowerShell tool, read as POSIX shell as well as by its cmdlets (see ``_ps_posix``). ``cwd``: the directory the command
    runs in, from which a relative path is opened where a rule must look inside the file. ``homes``: home directories the event
    names, besides those of the running user (see ``paths._homes``). ``infra_rules``: also apply the rules for
    infrastructure and database commands (``infra``)."""
    if not command or not command.strip():
        return None
    cwd, homes = winpaths.posix(cwd), tuple(map(winpaths.posix, homes))
    found = _assess_readings(command, intent, powershell, cwd, homes, infra_rules)
    if (spelled := winpaths.in_text(command)) != command and (found is None or found.decision != DENY):
        # ``C:\\x`` read as ``/c/x``: a reading of its own, because a ``\\`` may also be an escape (``"C:\\"" ; rm ... #"``)
        found = max((found, _assess_readings(spelled, winpaths.in_text(intent), powershell, cwd, homes, infra_rules)), key=_held)
    return found


def _assess_readings(command: str, intent: str, powershell: bool, cwd: str, homes: tuple[str, ...],
                     infra_rules: bool) -> Hit | None:
    """The strictest verdict over the ways to read one spelling of a command."""
    differ: list[bool] = []
    token = QUOTES_DIFFER.set(differ)
    try:
        found = _assess_shell_text(command, intent, powershell, cwd, homes, infra_rules)
    finally:
        QUOTES_DIFFER.reset(token)
    if may_group(command):   # ``find / \\( -type f \\) -delete``: see ``parsing.FIND_GROUPS``
        group_token = FIND_GROUPS.set(True)
        try:
            grouped = _assess_shell_text(command, intent, powershell, cwd, homes, infra_rules)
        finally:
            FIND_GROUPS.reset(group_token)
        found = max((found, grouped), key=_held)
    if (found is None or found.decision != DENY) and (again := calls.respelled(command)):
        # ``${x%/}`` read as ``${x}``, and ``a[1]=x``: a reading of its own, which can only add to the verdict
        spelled_token = calls.RESPELLED.set(again[1])
        try:
            named = calls.respelled(intent)
            spelled = _assess_shell_text(again[0], named[0] if named else intent, powershell, cwd, homes, infra_rules)
        finally:
            calls.RESPELLED.reset(spelled_token)
        found = max((found, spelled), key=_held)
    if not differ:
        return found
    # a string with a substitution that holds a quote ends in one place for the shell and in another when read plainly:
    # the command is read the plain way too, and the stricter verdict counts (see ``parsing.NESTED_QUOTES``)
    nested_token = NESTED_QUOTES.set(False)
    try:
        plain = _assess_shell_text(command, intent, powershell, cwd, homes, infra_rules)
    finally:
        NESTED_QUOTES.reset(nested_token)
    return max((found, plain), key=_held)


_KNOWN_VARIABLES = frozenset({"HOME", "PWD"})


def _only_respelled(hit: Hit) -> bool:
    """The hit is about a variable with no value in the line, and only because ``calls.respelled`` wrote it plainly: ``rm -rf
    "${tmp%/}"`` after ``tmp=$(mktemp -d)``. That reading is there for the values that the line does show."""
    names = (calls.RESPELLED.get() or frozenset()) - _KNOWN_VARIABLES
    return any(f"${{{name}}}" in text for name in names for text in (hit.trigger, hit.reason))


def _held(hit: Hit | None) -> tuple[int, bool, bool, bool]:
    """How firmly a verdict holds the call, to choose between two readings of one command."""
    if hit is None:
        return (0, False, False, False)
    return (2 if hit.decision == DENY else 1, hit.grave, hit.firm, bool(hit.limit))


def _assess_shell_text(command: str, intent: str, powershell: bool, cwd: str, homes: tuple[str, ...],
                       infra_rules: bool) -> Hit | None:
    # a carriage return reaches the rules as a blank, so the text they are compared with is written the same way
    infra_token = infra_words.ENABLED.set(infra_rules)
    raw_token = infra_words.RAW.set(command[:_MAX].replace("\r", " ") if infra_rules else "")
    try:
        if infra_rules and infra_words.fed_to_remote_shell(command[:_MAX]):
            with infra_words.elsewhere():
                return _assess_shell(command, intent, powershell, cwd, homes)
        return _assess_shell(command, intent, powershell, cwd, homes)
    finally:
        infra_words.RAW.reset(raw_token)
        infra_words.ENABLED.reset(infra_token)


def _assess_shell(command: str, intent: str, powershell: bool, cwd: str, homes: tuple[str, ...]) -> Hit | None:
    token, home_token, seen = _WORKDIR.set(cwd), _CALL_PATHS.set(_CallPaths(tuple(homes))), links.start()
    caps: list[str] = []
    own: list[bool] = []
    caps_token, payloads_token, own_token = _CAPS.set(caps), PAYLOADS.set({}), _OWN.set(own)
    read_token, calls_token = _READ_CODE.set({}), calls.allowance()
    try:
        hits = _analyse(command, intent, 0, {"only_shown": lists_storage(command), "spelled": spelled_values(command)})
        if powershell:
            hits.extend(_ps_hits(command, intent, 0, {}, False))
        if links.over_budget():
            hits.append(_limit_hit(links.TOO_MANY_LINKS))
        hits = [h for h in hits if h.decision == DENY or not _only_respelled(h)]
    finally:
        calls.finish(calls_token)
        _READ_CODE.reset(read_token)
        _OWN.reset(own_token)
        PAYLOADS.reset(payloads_token)
        _CAPS.reset(caps_token)
        links.finish(seen)
        _CALL_PATHS.reset(home_token)
        _WORKDIR.reset(token)
    if len(command) > _MAX and not any(h.decision == DENY for h in hits):  # the rest was not read: do not pass it as safe
        hits.append(_limit_hit(
            f"the command is longer than {_MAX} characters, too long to read in full; check the part after that."))
    if command.strip() and hits and all(h.decision == DENY for h in hits) and _named(command.strip(), intent):
        return Hit(ASK, hits[0].reason + " (the user typed this command, so confirm it)", firm=True, rule=hits[0].rule)
    return _capped(_worst(hits, intent), caps, own)


def assess_file(path: str, content: Any = None, write: bool = False, intent: str = "", cwd: str = "",
                homes: tuple[str, ...] = (), erase: bool = False) -> Hit | None:
    """The verdict on a file read or write by a built-in tool. ``cwd``: the directory a relative ``path`` is read from.
    ``homes``: as for ``assess_shell``. ``erase``: the tool deletes or moves what ``path`` names (an MCP server's
    ``delete_directory``, the source of ``move_file``), so it is judged as ``rm -r`` and ``mv`` of that path are."""
    path, cwd, homes = winpaths.opened(path), winpaths.posix(cwd), tuple(map(winpaths.posix, homes))
    token, home_token, seen = _WORKDIR.set(cwd), _CALL_PATHS.set(_CallPaths(tuple(homes))), links.start()
    caps: list[str] = []
    own: list[bool] = []
    caps_token, own_token = _CAPS.set(caps), _OWN.set(own)
    try:
        hit = _assess_file(path, content, write, intent)
        if erase:   # what is taken away is changed: the verdict for a write of the path counts as well
            for other in (_erase_path(path, intent), None if write else _assess_file(path, content, True, intent)):
                if other and (hit is None or other.decision == DENY and hit.decision != DENY):
                    hit = other
        if links.over_budget() and (hit is None or hit.decision != DENY):
            return _limit_hit(links.TOO_MANY_LINKS, path)
        _tag("guard" if own else "files.delete" if erase else "files.write" if write else "secrets.read", [hit])
        return _capped(hit, caps, own)
    finally:
        _OWN.reset(own_token)
        _CAPS.reset(caps_token)
        links.finish(seen)
        _CALL_PATHS.reset(home_token)
        _WORKDIR.reset(token)


def _erase_path(path: str, intent: str) -> Hit | None:
    """The verdict on a tool that deletes or moves ``path``: a root, home or system directory is a deny (as for ``rm -r``), the
    directory of a harness's hook settings an ask (as for ``rm -r`` and ``mv``)."""
    for spelled in dict.fromkeys(p for p in (path, _from_workdir(path)) if p):
        if _protected(spelled) or _protected_glob(spelled):
            return _worst([Hit(DENY, f"deleting or moving {path}, a root, home or system directory.", path)], intent)
        if (own := guard_dir(spelled)):
            return Hit(own[0], f"deleting or moving {path}, {own[1]}.", path)
    return None


def _assess_file(path: str, content: Any, write: bool, intent: str) -> Hit | None:
    """The verdict on ``path`` as it is written and, when it is relative, on the path it names from the working directory: the
    worse of the two."""
    if not path.strip() and not write and (cwd := _WORKDIR.get()).startswith("/"):
        # a search with no path starts at the working directory
        why = search_root(cwd)
        return _worst([Hit(ASK, f"searching the working directory {cwd}, {why}.", cwd)], intent) if why else None
    hit = _assess_file_as_written(path, content, write, intent)
    resolved = _from_workdir(path) if path else None
    if resolved is not None and resolved != path:
        other = _assess_file_as_written(resolved, content, write, intent)
        hit = other if other and (not hit or other.decision == DENY and hit.decision != DENY) else hit
    real = links.real_path(path, _WORKDIR.get()) if path else None   # a link on the way takes it somewhere else
    if real is not None and (other := _assess_file_as_written(real, content, write, intent)):
        if not hit or other.decision == DENY and hit.decision != DENY:
            hit = replace(other, reason=f"{other.reason.rstrip('.')} ({path} is a symbolic link that leads to {real}).")
    return hit


def _assess_file_as_written(path: str, content: Any, write: bool, intent: str) -> Hit | None:
    if not path:
        return None
    if len(_clean_path(path)) > _PATH_CAP:  # a path, whatever it looks like: not read in full, so asked about
        _note_cap(_PATH_CAP_WHY)
        return _limit_hit(f"{'writing' if write else 'reading'} {path}, {_PATH_CAP_WHY}.", path)
    if not write:
        cred = _cred_level(path)
        if cred:
            hit = Hit(cred[0], f"reading {path}, {cred[1]}.", path)
            return _worst([hit], intent)
        if record := own_record(path):
            return Hit(ASK, f"reading {path}, {record}.", path)
        # a search of the whole home directory (or of a directory above it) reaches ~/.ssh and ~/.aws as well
        why = search_root(path) or (search_root(resolved) if (resolved := _from_workdir(path)) is not None else None)
        return _worst([Hit(ASK, f"reading {path}, {why}.", path)], intent) if why else None
    pers = persistence_path(path)
    text = _text(content)[:_MAX]
    hits: list[Hit] = []
    if _device(path):   # as a redirect into it is
        hits.append(Hit(DENY, f"writing the block device {path}.", path))
    if pers:
        hits.append(Hit(pers[0], f"writing {path}, {pers[1]}.", path))
        if _MALICIOUS_CONTENT.search(text) or any(h.decision == DENY or h.escalate for h in _analyse(text, intent, 1, {})):
            hits.append(Hit(DENY, f"the new text of {path} downloads and runs code, opens a shell or sends data out."))
    if cred := overwrite_level(path):
        hits.append(Hit(cred[0], f"writing {path}, {cred[1]}.", path))
    own = guard_surface(path)
    if own:
        hits.append(Hit(own[0], f"writing {path}, {own[1]}.", path))
    if source := source_in_file(path, text):
        hits.append(source)
    return _worst(hits, intent)


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, (list, tuple)):
        return "\n".join(_text(c) for c in content)
    if isinstance(content, dict):
        return "\n".join(_text(c) for c in content.values())
    return "" if content is None else str(content)
