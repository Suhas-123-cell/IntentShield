"""Variables, brace lists and the working directory of one command line, which change what a stage names."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import replace
from typing import Any

from .core import _bin, _Stage
from .links import FOLLOW, KEEP_LAST, real_path
from .parsing import _ASSIGN, _INTERPRETERS, _SHELLS
from .paths import _READERS, _as_written, _norm, _pathlike, from_directory
from .powershell import _POWERSHELLS
from .quotes import _double_quote_end
from .runners import _unwrap
from .writes import _FIND_FILE_OUTPUT, _FIND_RUNS

# --- variables, brace expansion and the working directory of one command line ----------------------------------

_BLANKS = re.compile(r"[ \t\n]+")
_VAR_REF = re.compile(r"\$(?:\{(\w{1,40})\}|(\w{1,40}))")
_MAX_FILLED = 400_000   # characters that the values of variables may add to one simple command
_MAX_FILLED_LINE = 1_000_000   # the same for all simple commands of a line
_MAX_CUT = 20_000   # words into which the values of a line are cut, where the shell cuts them
_SHORT_VALUE = 1_000   # characters that each variable may always add to a command: a name, an option, a path (``_PATH_CAP``)
_MAX_VARIANTS = 32   # words of one for loop that are followed; the variants of a stage are capped at twice this
_MANY = ["\x00many"]   # what a variable holds after a loop over more words than that: not followed
_DECLARERS = frozenset({"export", "declare", "readonly", "local", "typeset"})
_BRACE = re.compile(r"(?<!\$)\{([^{}\s]{0,100},[^{}\s]{0,100})\}")
_BRACE_LONG = re.compile(r"(?<!\$)\{[^{}\s]*,[^{}\s]*\}")
# Programs whose arguments are paths that a brace list (``rm -rf {/,}``, ``cat ~/.ssh/{id_rsa,x}``) may spell.
_EXPANDED = frozenset({"rm", "rmdir", "unlink", "chmod", "chown", "chgrp", "mv", "shred", "truncate", "find"}) | _READERS


_BRACE_ARG, _BRACE_ALTS, _BRACE_WORDS, _BRACE_DEPTH = 300, 16, 64, 4


def _braces(arg: str, depth: int = 0, cut: list[bool] | None = None) -> list[str]:
    """The words bash makes of ``arg`` when it holds a brace list: ``{/,}`` is ``/`` and the empty word. A list that is past a
    limit
    (an argument of more than 300 characters, 16 alternatives, 64 words or 4 levels) is not expanded in full: ``cut`` gets a
    ``True``."""
    m = _BRACE.search(arg)
    if not m:
        if cut is not None and "{" in arg and "," in arg and _BRACE_LONG.search(arg) and (_pathlike(arg) or arg.startswith("{")):
            cut.append(True)   # a list too long for ``_BRACE`` to match is not expanded
        return [arg]
    alts = m[1].split(",")
    if depth >= _BRACE_DEPTH or len(arg) > _BRACE_ARG or len(alts) > _BRACE_ALTS:
        if cut is not None and (_pathlike(arg) or arg.startswith("{")):
            cut.append(True)
        if depth >= _BRACE_DEPTH or len(arg) > _BRACE_ARG:
            return [arg]
    out: list[str] = []
    for alt in alts[:_BRACE_ALTS]:
        out.extend(_braces(arg[:m.start()] + alt + arg[m.end():], depth + 1, cut))
        if len(out) >= _BRACE_WORDS:
            if cut is not None:
                cut.append(True)
            break
    return out[:_BRACE_WORDS]


# Programs whose words are not paths to resolve against the working directory: ``su`` and ``eval`` run the text they are given
# (which is read with the working directory as it is), ``ssh`` names a host, ``xargs`` and ``fd`` run another command, and ``cd``
# is followed on its own.
_NO_PATHS = frozenset({"su", "eval", "exec", "ssh", "xargs", "fd", "fdfind", "cd", "pushd", "popd"})
# Shells and interpreters take path arguments like any program (``python3 script.py id_rsa``), and they run text too: a word of
# code is not a path, so a word that holds a space, a quote or a shell operator is left as it is, and so is the word that
# follows ``-c``, ``-e`` and the like, which is code or a module name.
_CODE_RUNNERS = _SHELLS | _INTERPRETERS | _POWERSHELLS
_CODE_WORD = re.compile(r"[\s()'\"`;&|<>]")
_CODE_OPTION = re.compile(r"-[A-Za-z0-9]*[ceE]|-[pPrmM]|--(?:eval|print|require|command|module)|-(?:Command|EncodedCommand)",
                          re.I)
# The option that names a directory, for the programs that take it written next to its letter (``-tDIR``, ``-dDIR``).
_DIRECTORY_OPTION = {"cp": "t", "mv": "t", "install": "t", "ln": "t", "unzip": "d", "tar": "C"}
_DISK_COPIERS = frozenset({"dd", "dcfldd", "dc3dd"})   # ``if=FILE`` and ``of=FILE`` name the files
_UPLOADERS = frozenset({"curl", "wget", "http", "https", "xh"})   # ``@FILE`` and ``name=@FILE`` name the file sent
_FILE_FIELD = re.compile(r"((?:[^=@\s]{1,40}=)?@)(.+)")
# ``host:path`` and ``user@host:path`` are not local paths.
_REMOTE_WORD = re.compile(r"^(?:[\w.+-]{1,64}@)?[\w.-]{1,255}:(?!//)")


# A word that holds a space and then an option or an absolute path (``ssh -i ~/.ssh/work``, the value of ``git config
# core.sshCommand``) is a command line, not a path of the directory the command runs in.
_COMMAND_LINE = re.compile(r"\s(?:-|~/|/|\$)")


def _under(cwd: str, arg: str) -> str:
    """``arg`` as a path from the directory ``cwd`` when it is relative, else as it is."""
    if FOLLOW.get():   # the path a link on the way leads to, for an absolute path and a ``~`` path as well
        return (real_path(arg, cwd) or arg) if arg and not arg.startswith("-") else arg
    if not arg or arg.startswith(("-", "/", "~", "$")) or "://" in arg or _COMMAND_LINE.search(arg):
        return arg
    return from_directory(cwd, arg)


def _resolved_word(cwd: str, name: str, arg: str) -> str:
    """One word of a command with the path it holds read from ``cwd``: a plain word, the value of ``--option=VALUE``, the files
    ``dd`` names with ``if=`` and ``of=`` and the file a ``curl -d @FILE`` sends. A flag, a remote name and any other word
    that is not a relative path is left as it is."""
    if arg.startswith("--") and "=" in arg:
        option, _, value = arg.partition("=")
        return f"{option}={_under(cwd, value)}" if value else arg
    if arg.startswith("-") and not arg.startswith("--") and name in _DIRECTORY_OPTION:
        if m := re.fullmatch(rf"(-[A-Za-z]{{0,10}}?{_DIRECTORY_OPTION[name]})(.+)", arg):
            return m[1] + _under(cwd, m[2])   # the directory written next to its option: -tDIR, -atDIR, -dDIR, -CDIR
    if not arg or arg.startswith("-"):
        return arg
    if name in _DISK_COPIERS and "=" in arg:
        key, _, value = arg.partition("=")
        return f"{key}={_under(cwd, value)}" if key in ("if", "of") else arg
    if name in _UPLOADERS and (field := _FILE_FIELD.fullmatch(arg)):
        return field[1] + _under(cwd, field[2])
    if "=" in arg or "@" in arg or _REMOTE_WORD.match(arg):
        return arg
    return _under(cwd, arg)


def _git_config(args: list[str]) -> bool:
    """The arguments of a ``git config`` command (after the options of git itself, which may be ``-c k=v`` or ``-C dir``)."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") else 1
    return i < len(args) and args[i] == "config"


def _in_dir(cwd: str, name: str, argv: list[str]) -> list[str]:
    """``argv`` with the relative paths of the program resolved against ``cwd``, which is where it runs: the one step that gives
    every rule that reads a path the same path as the absolute spelling."""
    head, args = argv[0], argv[1:]
    if name in ("chmod", "chown", "chgrp") and not any(a.startswith("--reference") for a in args):
        out, skipped = list[str](), False
        for a in args:
            if not skipped and not a.startswith("-"):
                skipped = True
                out.append(a)  # the mode or the owner
            else:
                out.append(_resolved_word(cwd, name, a))
        return [head, *out]
    if name == "find":   # the roots, the files -fprint makes and the words of a command that -exec runs
        out, stopped, running, program, prev = list[str](), False, False, False, ""
        for a in args:
            if running:
                if a == ";" or (a == "+" and prev.endswith("{}")):
                    running = False
                    out.append(a)
                elif program:
                    program = False
                    out.append(a)
                else:
                    out.append(a if a.startswith("-") or "{" in a else _under(cwd, a))
            elif a in _FIND_RUNS:
                running = program = True
                out.append(a)
            elif prev in _FIND_FILE_OUTPUT:
                out.append(_under(cwd, a))
            else:
                stopped = stopped or a.startswith("-") or a in ("(", "!", ")")
                out.append(a if stopped else _under(cwd, a))
            prev = a
        return [head, *out]
    if name == "git" and _git_config(args):   # a name and a value (``core.editor vim``), not paths; ``--file F`` names one
        return [head, *(_resolved_word(cwd, name, a) if k and args[k - 1] in ("-f", "--file") else a for k, a in enumerate(args))]
    if name == "chattr":   # ``+i``, ``=a`` and ``-i`` are attributes; every other word is a file
        return [head, *(a if a.startswith(("+", "=")) else _resolved_word(cwd, name, a) for a in args)]
    if name in _CODE_RUNNERS:
        out, code = list[str](), False
        for a in args:
            out.append(a if code or _CODE_WORD.search(a) else _resolved_word(cwd, name, a))
            code = bool(_CODE_OPTION.fullmatch(a))
        return [head, *out]
    read = {a: _resolved_word(cwd, name, a) for a in dict.fromkeys(args)}   # a long line may hold one word thousands of times
    return [head, *(read[a] for a in args)]


_ACTS_ON_THE_LINK = frozenset({"rm", "unlink", "rmdir", "mv", "ln"})   # see ``links.KEEP_LAST``
_PER_WORD = 8   # relative words of one command that are each tried on their own; a command with more is tried whole


def _moved_stages(stage: _Stage, cwd: str, follow: bool = False) -> list[_Stage]:
    """The versions of the stage with its relative paths read from ``cwd``: all of them at once, and (up to ``_PER_WORD`` of
    them) each one alone, since a word that is not a path (``mklabel`` of ``parted``, a mode, a pattern) must stay as it is for
    the rules that read it. A program that only runs the text it is given (``su``, ``eval``, ``ssh``) has none. The rules that
    look at a path read it from here as well as as written, so ``../../../dev/sda`` from ``/Users/x/proj`` is ``/dev/sda`` for
    every program that names a path, not only for those with a rule of their own for a relative one. With ``follow`` the words
    that name a path through a symbolic link are replaced by the real path, and only those (see ``links``)."""
    token = FOLLOW.set(follow)
    words = _unwrap(stage)[0].argv
    last = KEEP_LAST.set(bool(words) and _bin(words[0]) in _ACTS_ON_THE_LINK)
    try:
        return _moved(stage, cwd)
    finally:
        KEEP_LAST.reset(last)
        FOLLOW.reset(token)


def _moved(stage: _Stage, cwd: str) -> list[_Stage]:
    bare, _ = _unwrap(stage)
    name = _bin(bare.argv[0]) if bare.argv else ""
    if name in _NO_PATHS:
        return []
    argv = _in_dir(cwd, name, bare.argv) if bare.argv else []
    redirects = [(op, t if op == "<<<" or t.isdigit() else _under(cwd, t)) for op, t in bare.redirects]
    words = [i for i, (before, after) in enumerate(zip(bare.argv, argv)) if before != after]
    targets = [i for i, (before, after) in enumerate(zip(bare.redirects, redirects)) if before != after]
    if not words and not targets:
        return []
    whole = replace(bare, argv=argv, redirects=redirects)
    if len(words) + len(targets) == 1:
        return [whole]
    if len(words) + len(targets) > _PER_WORD:
        pathlike = [after if "/" in before or before.startswith(".") else before for before, after in zip(bare.argv, argv)]
        return [whole, replace(bare, argv=pathlike, redirects=redirects)]
    out = [whole]
    for i in words:
        out.append(replace(bare, argv=[*bare.argv[:i], argv[i], *bare.argv[i + 1:]]))
    for i in targets:
        out.append(replace(bare, redirects=[*bare.redirects[:i], redirects[i], *bare.redirects[i + 1:]]))
    return out


def _cd_target(argv: list[str], cwd: str | None) -> str | None:
    """The directory a ``cd`` or ``pushd`` moves to: None when it is not known (``cd -``, a variable, a relative path from an
    unknown directory)."""
    args = [a for a in argv[1:] if a != "--" and not (a.startswith("-") and a != "-")]
    if not args:
        return "~" if _bin(argv[0]) == "cd" else cwd
    target = args[0]
    if target == "-" or "$" in target.replace("$HOME", "").replace("${HOME}", "") or "`" in target or "*" in target:
        return None
    if target.startswith("/"):
        return _as_written(target)   # as written: a later climb is made on this path, not on the home of the process
    if target.startswith(("~", "$HOME", "${HOME}")):
        return _norm(target)
    if not cwd:
        return None
    return _as_written(cwd + "/" + target) if cwd.startswith("/") else _norm(cwd + "/" + target)


_KNOWN_VAR = re.compile(r"\$\{?(?:HOME|USERPROFILE)\}?(?![\w{])")


def _dynamic(value: str) -> bool:
    """The text holds something this reading cannot know: a command substitution or a variable other than ``$HOME``, which the
    rules read as the home directory (``f=$HOME/.ssh/id_rsa; cat $f`` is ``cat ~/.ssh/id_rsa``, as ``f=~/.ssh/id_rsa`` is)."""
    rest = _KNOWN_VAR.sub("", value)
    return "$" in rest or "`" in rest


_READ_VALUED = frozenset({"-d", "-n", "-N", "-p", "-t", "-u", "-i", "-a", "-k"})


def _read_names(args: list[str]) -> list[str]:
    """The variables ``read`` fills: its words that are no option and no value of one."""
    names: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = a in _READ_VALUED
        else:
            names.append(a)
    return names



def _assign(env: dict[str, list[str]], word: str) -> None:
    """Records ``NAME=value`` in ``env``; ``NAME+=value`` adds to each value the name has, and a value that is built when
    the command runs leaves the name unknown."""
    key, _, value = word.partition("=")
    if _dynamic(value):
        env.pop(key.rstrip("+"), None)
    elif key.endswith("+"):
        env[key[:-1]] = [old + value for old in env.get(key[:-1], [""])]
    else:
        env[key] = [value]


def _track(st: _Stage, env: dict[str, list[str]], where: dict[str, Any], fed: list[str] | None = None) -> None:
    """What one stage changes for the stages after it: variables it sets (``X=v``, ``export X=v``, ``for x in a b``, a ``read``
    that is given the words ``fed``) and the directory a ``cd``, ``pushd`` or ``popd`` moves to."""
    bare, _ = _unwrap(st)
    if not bare.argv:
        for a in bare.assigns:
            _assign(env, a)
        return
    name = _bin(bare.argv[0])
    if name in _DECLARERS:
        for a in bare.argv[1:]:
            if _ASSIGN.match(a):
                _assign(env, a)
    elif name == "for" and len(bare.argv) >= 4 and bare.argv[2] == "in":
        words = bare.argv[3:]
        if any(_dynamic(w) for w in words):
            env.pop(bare.argv[1], None)
        elif len(words) > _MAX_VARIANTS:
            env[bare.argv[1]] = _MANY
        else:
            env[bare.argv[1]] = list(words)
    elif name == "eval":   # eval d=/: the text may set any name it holds
        for a in bare.argv[1:]:
            for key in re.findall(r"(?<![\w$])([A-Za-z_]\w*)\+?=", a):
                env.pop(key, None)
    elif name == "read" and fed and not any(_dynamic(w) for w in fed):
        for a in bare.argv[1:]:
            env.pop(a, None)
        for a in _read_names(bare.argv[1:]):   # echo KEY | while read f: f is one of the words, whichever
            env[a] = _MANY if len(fed) > _MAX_VARIANTS else list(fed)
    elif name in ("read", "unset") or name == "mapfile":
        for a in bare.argv[1:]:
            env.pop(a, None)
    elif name in ("cd", "pushd"):
        if name == "pushd":
            where.setdefault("stack", []).append(where.get("cwd"))
        where["cwd"] = _cd_target(bare.argv, where.get("cwd"))
    elif name == "popd":
        stack = where.setdefault("stack", [])
        where["cwd"] = stack.pop() if stack else None


_MAX_COPIED = 10_000   # characters of a value that is made of the values of other variables


def _copied(text: str, env: dict[str, list[str]], copies: dict[str, list[str]]) -> list[str]:
    """What ``text`` may be with the variables in it filled in, nothing when one of them is not known, or ``_MANY`` when that is
    too much to follow."""
    found = [""]
    at = 0
    for m in _VAR_REF.finditer(text):
        name = m[1] or m[2]
        values = [m[0]] if _KNOWN_VAR.fullmatch(m[0]) else copies.get(name) or env.get(name) or []
        if not values:
            return []
        if values is _MANY or len(found) * len(values) > _MAX_VARIANTS:
            return _MANY
        found = [f + text[at:m.start()] + v for f in found for v in values]
        if max(map(len, found)) > _MAX_COPIED:
            return _MANY
        at = m.end()
    found = [f + text[at:] for f in found]
    return [] if any(_dynamic(f) for f in found) else found


def _track_copies(st: _Stage, env: dict[str, list[str]], copies: dict[str, list[str]], cut: frozenset[str]) -> None:
    """Keeps in ``copies`` the variables whose value is made of others (``y=$x``, ``for d in $dirs``), before ``_track`` changes
    ``env``. They are apart from ``env`` because a rule asks about a path that is not known, and must go on doing so."""
    bare, _ = _unwrap(st)
    name = _bin(bare.argv[0]) if bare.argv else ""
    if name == "for" and len(bare.argv) >= 4 and bare.argv[2] == "in":
        words = list[str]()
        copied = any("$" in w for w in bare.argv[3:])
        for word in bare.argv[3:] if copied else []:
            values = _copied(word, env, copies)
            if not values or values is _MANY:
                words = values
                break
            bare_word = any((m[1] or m[2]) in cut for m in _VAR_REF.finditer(word))
            words += [w for v in values for w in (_BLANKS.split(v.strip()) if bare_word else [v])]
        copies.pop(bare.argv[1], None)
        if words:
            copies[bare.argv[1]] = words if len(words) <= _MAX_VARIANTS else _MANY
        return
    if name in ("read", "unset", "mapfile", "eval"):
        for word in bare.argv[1:]:
            for key in [word, *re.findall(r"(?<![\w$])([A-Za-z_]\w*)\+?=", word)]:
                copies.pop(key, None)
        return
    for word in bare.assigns if not name else [a for a in bare.argv[1:] if _ASSIGN.match(a)] if name in _DECLARERS else []:
        key, _, value = word.partition("=")
        adds, key = key.endswith("+"), key.rstrip("+")
        if not adds and not _dynamic(value):
            copies.pop(key, None)
            continue
        before = (copies.get(key) or env.get(key) or [""]) if adds else [""]
        made = _copied(value, env, copies)
        copies.pop(key, None)
        if made and (before is _MANY or made is _MANY or len(before) * len(made) > _MAX_VARIANTS
                     or max(map(len, before)) + max(map(len, made)) > _MAX_COPIED):
            copies[key] = _MANY
        elif made:
            copies[key] = [b + v for b in before for v in made]


def _outside_quotes(text: str) -> frozenset[str]:
    """The variables that stand outside double quotes somewhere in ``text`` (without its single-quoted data): the shell cuts
    the value of such a one into words."""
    names, i = set[str](), 0
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            i = _double_quote_end(text, i + 1) + 1
        elif text[i] == "$" and (m := _VAR_REF.match(text, i)):
            names.add(m[1] or m[2])
            i = m.end()
        else:
            i += 1
    return frozenset(names)


def _expand_vars(st: _Stage, env: dict[str, list[str]], notes: list[str] | None = None,
                 room: list[int] | None = None, cut: frozenset[str] = frozenset()) -> list[_Stage]:
    """The stage with the variables set earlier in the same command line replaced by their values (one stage for each value
    a ``for`` variable takes): ``RM=rm; $RM -rf /`` is ``rm -rf /``. ``room``: how many characters the values may still add
    to the line (``_MAX_FILLED_LINE``), and into how many words they may be cut (``_MAX_CUT``). When a
    command would grow by more than ``_MAX_FILLED``, the variables that add the most stay as they are and ``notes`` says so; one
    with a short value is still filled in where it first stands, so padding cannot hide what a command names.

    ``cut``: the variables whose values the shell cuts into words (``x='rm -rf'; $x ~``). A command that uses one is there
    twice, first with each value as one word and then with it cut."""
    left = [_MAX_FILLED_LINE, _MAX_CUT] if room is None else room
    if not env:
        return [st]
    used = Counter(n for a in [*st.argv, *(t for _, t in st.redirects)] for m in _VAR_REF.finditer(a) for n in (m[1] or m[2],)
                   if n in env)
    names = set(used)
    if not names:
        return [st]
    if notes is not None and any(env[n] is _MANY for n in names):
        notes.append(f"a variable set by a loop over more than {_MAX_VARIANTS} words")
    names = {n for n in names if env[n] is not _MANY}
    if not names:
        return [st]
    combos: list[dict[str, str]] = [{}]
    for n in sorted(names):
        combos = [{**c, n: v} for c in combos for v in env[n]]
        if len(combos) > 2 * _MAX_VARIANTS:
            combos = combos[:2 * _MAX_VARIANTS]
            if notes is not None:
                notes.append("variables that hold too many combinations of values")

    longest = {n: max(map(len, env[n]), default=0) for n in names}
    adds = {n: used[n] * longest[n] * len(combos) for n in names}
    here, times = _MAX_FILLED, dict[str, int]()   # how often a variable is filled in, for those that are not filled in each time
    for n in sorted(names, key=lambda n: (adds[n], n)):
        if adds[n] > _SHORT_VALUE and adds[n] > min(here, left[0]):
            times[n] = _SHORT_VALUE // max(longest[n], 1)
        else:
            here, left[0] = here - adds[n], left[0] - adds[n]
    if times and notes is not None:
        notes.append(f"variables whose values add more than {_MAX_FILLED} characters to a command")

    def filled(values: dict[str, str], split: bool = False) -> _Stage:
        again = dict(times)

        def value(m: re.Match[str]) -> str:
            name = m[1] or m[2]
            if name in again:
                again[name] -= 1
                if again[name] < 0:
                    return m[0]
            text = values.get(name, m[0])
            return _BLANKS.sub("\0", text) if split and name in cut else text

        words = [_VAR_REF.sub(value, a) for a in st.argv]
        if split:
            words = [w for word in words for w in (filter(None, word.split("\0")) if "\0" in word else (word,))]
        return _Stage(words, [(op, _VAR_REF.sub(value, t)) for op, t in st.redirects],
                      st.piped, st.pipeline, st.sudo, list(st.assigns), st.xargs)

    out = [filled(c) for c in combos]
    for c in combos:
        words = sum(used[n] * len(text.split()) for n, text in c.items() if n in cut and _BLANKS.search(text))
        left[1] -= words
        if words and left[1] < 0:
            if notes is not None:
                notes.append(f"variables whose values are more than {_MAX_CUT} words")
            break
        if words:
            stage = filled(c, split=True)
            out.append(replace(stage, redirects=[(op, t.replace("\0", " ")) for op, t in stage.redirects]))
    return out
