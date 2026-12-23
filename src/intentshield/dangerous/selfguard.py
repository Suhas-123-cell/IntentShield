"""The guard's own surface: the hook settings and the state a command must not delete, edit or switch off."""
from __future__ import annotations

import fnmatch
import functools
import os
import posixpath
import re
from contextvars import ContextVar
from dataclasses import replace
from pathlib import Path
from typing import Callable, ParamSpec, TypeVar, cast

from intentshield import winpaths

from .core import (
    _CALL_PATHS,
    _MAX_DEPTH,
    _PATH_CAP,
    _PATH_CAP_WHY,
    _STATE_DIR,
    _TOO_DEEP,
    _WORKDIR,
    ASK,
    DENY,
    Hit,
    _bin,
    _is_opt,
    _limit_hit,
    _note_cap,
    _note_own,
    _Stage,
)
from .parsing import _INTERPRETERS
from .paths import _clean_path, _cred_level, _ends_in_glob, _glob_hits, _home_or_above, _norm, _pathlike, persistence_path
from .writes import _find_roots

# --- the guard's own surface -------------------------------------------------------------------------------------

_P = ParamSpec("_P")
_R = TypeVar("_R")


def _own(rule: Callable[_P, _R | None]) -> Callable[_P, _R | None]:
    """``rule`` as it is, and a note (``core._OWN``) whenever it finds something: a verdict about the guard's own files is one
    the user's allow list does not relax, also when another ask of the same call is the one reported."""
    @functools.wraps(rule)
    def noted(*args: _P.args, **kwargs: _P.kwargs) -> _R | None:
        found = rule(*args, **kwargs)
        if found is not None:
            _note_own()
        return found
    return noted


def _once(rule: Callable[_P, _R]) -> Callable[_P, _R]:
    """``rule`` answers once in a call for the same path (its first argument): a line may name one path thousands of times."""
    @functools.wraps(rule)
    def kept(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        call, key = _CALL_PATHS.get(), (rule.__name__, *args, *kwargs.values())
        if call is None or len(str(args[0])) > _PATH_CAP:   # a path over the limit is noted each time
            return rule(*args, **kwargs)
        if key not in call.guards:
            call.guards[key] = rule(*args, **kwargs)
        return cast(_R, call.guards[key])
    return kept


_MACHINE_DIR = "/etc/intentshield"   # the rules for every account of the machine
_GUARD_SURFACE = re.compile(
    r"^(?:/private)?/etc/intentshield(?:/|$)|(?:^|/)(?:\.claude/(?:settings[\w.-]*\.json|hooks/)|\.codex/(?:config\.toml|hooks\.json)|\.cursor/hooks\.json|"
    r"\.gemini/settings\.json|\.copilot/(?:settings\.json|hooks/)|(?:\.config/opencode|\.opencode)/(?:plugins?/|opencode\.jsonc?$|config\.json$)|\.github/(?:hooks/[^/]*\.json|copilot/settings[\w.-]*\.json)|\.intentshield(?:/|$)|claude-code/managed-settings[\w.-]*\.json|claudecode/managed-settings\.json)",
                            re.I)
# IntentShield's programs (``bin/intentshield-hook``, ``bin/intentshield-mcp``), its installed package, and the MCP client
# files that hold a server behind its proxy: a write to any of them stops the hook or the proxy from running as installed.
_PROGRAM = re.compile(r"(?:^|/)(?:bin|Scripts)/intentshield[\w-]*(?:\.exe)?$", re.I)
_SITE_PACKAGE = re.compile(r"(?:^|/)(?:site|dist)-packages/(?:intentshield(?:/|$)|"
                           r"intentshield_mcp-[\w.]+\.(?:dist|egg)-info(?:/|$))", re.I)
_CLIENT_FILES = frozenset({".mcp.json", "mcp.json", ".claude.json", "claude_desktop_config.json", "settings.json",
                           "mcp-config.json", "opencode.json", "opencode.jsonc"})
_PACKAGE_DIR = posixpath.normpath(winpaths.posix(str(Path(__file__).resolve().parents[1])))
_WHY_PROGRAM = "IntentShield's own program or installed package, which is how the guard is switched off"
_WHY_CLIENT = "an MCP client file that sends its servers through the IntentShield proxy, which is how the proxy is bypassed"
_SELF_FILES = re.compile(r"(?:^|[;&|(\n]\s{0,5})(?:sudo\s+)?(?:rm|mv|unlink|chmod|chown|truncate|shred|rmdir)\b[^;&|\n]{0,200}"
                         r"(?:\.intentshield\b|(?<![\w.])/etc/intentshield\b|\b(?:hooks|threats)\.db\b|(?:bin/|Scripts/|which\s+|command\s+-v\s+|type\s+-p\s+)"
                         r"intentshield[\w-]*)")
# The guard's databases as a command names them. ``decisions.db`` only with its directory: a project may hold a file of that name.
_DB = r"\b(?:(?:hooks|threats)\.db|(?<=\.intentshield/)decisions\.db)\b"
_SELF_SQL = re.compile(r"(?:^|[;&|(\n]\s{0,5})sqlite3?\b[^\n]{0,1200}" + _DB, re.I)
_SQL_WRITE = re.compile(r"\b(?:delete\s+from|drop\s+(?:table|index|view|trigger)|update\s+(?:or\s+\w+\s+)?\w+|"
                        r"insert\s+(?:or\s+\w+\s+)?into|replace\s+into|alter\s+table|vacuum|pragma\s+writable_schema|"
                        r"create\s+(?:temp(?:orary)?\s+)?(?:unique\s+|virtual\s+)?(?:table|trigger|view|index)|"
                        r"reindex|analyze)\b|\bpragma\s+\w+\s*=", re.I)
# sqlite3's own commands that run or load a script it cannot be seen to hold (``.read FILE``), or that open another database or
# send output to a file (``.open``, ``.output``, ``.once`` with a path: the guard's database is one such file). sqlite3 takes a
# dot-command by any prefix of its name that is long enough, so ``.out`` is ``.output``.
_SQL_DOT = re.compile(r"(?<![\w.])\.(?:read|restore|import)\b|(?<![\w-])-init\b|"
                      r"(?<![\w.])\.(?:op(?:en?)?|ou(?:t(?:p(?:ut?)?)?)?|onc?e?)[ \t]+\S", re.I)
# ``.shell`` and ``.system`` (or a prefix of either): sqlite3 hands the rest of the line to the shell.
_SQL_SHELL = re.compile(r"(?:^|\n)[ \t]*\.(?:sh(?:e(?:ll?)?)?|sy(?:s(?:t(?:em?)?)?)?)[ \t]+([^\n]+)", re.I)
_SQL_SHELL_DEPTH: ContextVar[int] = ContextVar("intentshield_sqlite_shell_depth", default=0)
# sqlite3 fed a script on its standard input, by a redirect from a file or a pipe: what the script holds is not in the command.
_SQL_STDIN = re.compile(
    r"(?:^|[;&|(\n]\s{0,5})sqlite3?\b[^\n;&|]{0,1200}" + _DB + r"[^\n;&|]{0,1200}(?<!<)<(?!<)|"
    r"(?:^|[;&|(\n]\s{0,5})sqlite3?\b[^\n;&|]{0,1200}(?<!<)<(?!<)[^\n;&|]{0,1200}" + _DB + r"|"
    r"(?<!\|)\|\s{0,5}sqlite3?\b[^\n;&|]{0,1200}" + _DB + r"['\"]?\s{0,5}(?:$|[;&|)\n<>])", re.I)
_ALLOW_ACTIONS = frozenset({"command", "read", "write", "remove"})   # of ``intentshield allow``: the ones that change the list
_RULE_ACTIONS = frozenset({"ask", "deny", "remove"})   # of ``intentshield rule``
_ALLOW_FILE, _RULES_FILE = "allow.json", "rules.json"
_LOG_FILE = "decisions.db"
_WHY_LOG_TEXT = ("this names IntentShield's decision log, which holds the commands the guard held in earlier sessions and other "
                 "projects (the user reads it with `intentshield log`).")
# The log's own files, and the copies a damaged log is moved to (``decisions.db.corrupt``, ``.corrupt.1`` to ``.corrupt.9``).
_OWN_RECORD = re.compile(r"(?:(?:^|/)\.|^(?:/private)?/etc/)intentshield/(allow\.json|rules\.json|"
                         r"decisions\.db(?:-wal|-shm|-journal|\.corrupt(?:\.\d)?|\.lock)?)$", re.I)


def own_record(path: str) -> str | None:
    """Why a read of ``path`` is asked about, when it is the user's allow list, the user's rules or the decision log in
    IntentShield's state directory: the first two tell what is let through and what is held, the log holds commands of other
    sessions and projects."""
    p = _clean_path(path.strip().strip("\"'").replace("\\", "/"))
    if not p or len(p) > _PATH_CAP:
        return None
    found = (_OWN_RECORD.search(_norm(p) if p.startswith(("~", "$", "/")) else posixpath.normpath(p))
             or _OWN_RECORD.search(_as_default(p)))
    if not found:
        return None
    _note_own()
    return ("IntentShield's allow list, which tells what the guard no longer asks about" if found[1].lower() == _ALLOW_FILE
            else "the user's own rules for IntentShield, which tell what the guard holds" if found[1].lower() == _RULES_FILE
            else "IntentShield's decision log, which holds the commands the guard held in earlier sessions and other projects")


def _as_default(text: str) -> str:
    """``text`` with IntentShield's own files in the directory of the hook's database, when it is another one, written as they
    are in ``~/.intentshield``. A relative path is read from the call's working directory."""
    state = _STATE_DIR.get()
    if not state:
        return text
    for place in (state, _real(state)):
        text = re.sub(rf"{re.escape(place)}/(?={_STATE_FILE.pattern})", "~/.intentshield/", text)
    if not text.startswith(("~", "$", "/")) and not re.search(r"\s", text):
        absolute = _absolute(text)
        if posixpath.dirname(absolute) in (state, _real(state)):
            return "~/.intentshield/" + posixpath.basename(absolute)
    return text


# Code of an interpreter that loads IntentShield's own command line (``from intentshield.__main__ import main``).
_OWN_COMMAND_CODE = re.compile(r"\bintentshield\b[^\n]{0,200}\b(?:__main__|main|allowlist|ownrules|install)\b")
_OWN_CHANGE_CODE = re.compile(r"\b(?:allow|rule|uninstall|unwrap)\b|"
                              r"\b(?:allowlist|ownrules)\b[^\n]{0,200}\b_?(?:save|run|default_path)\b")
_PACKAGE_MANAGERS = frozenset({"pip", "pip3", "pipx", "uv", "conda", "mamba", "poetry", "pdm", "brew", "python", "python3"})
_SELF_WRITE_CODE = re.compile(r"\b(?:write|dump|unlink|remove|rmtree|replace|rename|truncate|write_text|copyfile|move)\b|"
                              r"open\([^)]{0,200}['\"][wa]", re.I)


def _absolute(path: str) -> str:
    """``path`` as an absolute path (a relative one from the call's working directory), or "" when it cannot be told."""
    if path.startswith(("~", "$")):
        home = _norm(path)
        return winpaths.home() + home[1:] if home.startswith("~") else ""
    try:
        base = _WORKDIR.get() or winpaths.posix(os.getcwd())
    except OSError:
        return ""
    return posixpath.normpath(posixpath.join(base, path))


def _wrapped_client_file(path: str) -> bool:
    """The file exists and holds a server that starts the transparent proxy."""
    try:
        with open(winpaths.on_disk(path), "rb") as handle:
            text = handle.read(1_000_000).decode("utf-8", "replace").lower()
    except OSError:
        return False
    return "--transparent" in text and "intentshield" in text


# The files of a harness's settings directory that hold its hooks, as paths inside the directory.
_RELOCATED_FILE = re.compile(r"(?:settings[\w.-]*\.json|config\.toml|hooks\.json|hooks(?:/.*)?)", re.I)
# IntentShield's own files in the directory of its database, when that is not ``~/.intentshield``. The directory may be the
# user's project: nothing else in it is one of them.
_STATE_FILE = re.compile(r"(?:allow|rules)\.json|(?:hooks|threats|decisions)\.db[\w.-]*", re.I)


_OPENCODE_FILE = re.compile(r"(?:plugins?/.|(?:opencode\.jsonc?|config\.json)$)", re.I)
_RELOCATING = ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME")
_RELOCATING_WORD = re.compile(r"^\$(?:\{(" + "|".join(_RELOCATING) + r")\}|(" + "|".join(_RELOCATING) + r")(?![A-Za-z0-9_]))")


def _real(path: str) -> str:
    """``path`` with its symbolic links followed (``/tmp`` is ``/private/tmp`` on macOS), or as it is when that cannot be done."""
    try:
        return winpaths.real(path).replace("\\", "/")
    except (OSError, ValueError):
        return path


def _relocated_dirs() -> tuple[str, ...]:
    """The directories that ``_RELOCATING`` name, as absolute paths in lower case, as written and with their
    links followed. The hook inherits them from the harness that started it, and that harness reads its hook settings there
    and not in ``~/.claude`` or ``~/.codex``."""
    found: list[str] = []
    for name in _RELOCATING:
        value = os.environ.get(name, "").strip()
        if value and "\n" not in value:
            written = posixpath.normpath(winpaths.posix(os.path.expanduser(value)).replace("\\", "/"))
            found += [written, _real(written)]
    return tuple(dict.fromkeys(d.lower() for d in found if d.startswith("/") and d.strip("/")))


def _relocated_spellings(path: str) -> tuple[str, ...]:
    """``path`` as absolute paths in lower case to compare with ``_relocated_dirs``: ``$CLAUDE_CONFIG_DIR`` or ``$CODEX_HOME`` at
    its start is replaced by the directory it names, and the path is given as written and with its links followed. Empty when
    it cannot be told."""
    named = _RELOCATING_WORD.match(path)
    if named:
        value = os.environ.get(named[1] or named[2], "").strip()
        path = winpaths.posix(os.path.expanduser(value)).replace("\\", "/") + path[named.end():] if value else path
    absolute = _absolute(path)
    return tuple(dict.fromkeys(p.lower() for p in (absolute, _real(absolute)))) if absolute else ()


def _moved_opencode() -> tuple[str, ...]:
    """OpenCode's folders that ``XDG_CONFIG_HOME`` and ``OPENCODE_CONFIG_DIR`` name, as ``_relocated_dirs`` gives others."""
    base, extra = (os.environ.get(name, "").strip() for name in ("XDG_CONFIG_HOME", "OPENCODE_CONFIG_DIR"))
    found: list[str] = []
    for value in (posixpath.join(base, "opencode") if base else "", extra):
        if value and "\n" not in value:
            written = posixpath.normpath(winpaths.posix(os.path.expanduser(value)).replace("\\", "/"))
            found += [written, _real(written)]
    return tuple(dict.fromkeys(d.lower() for d in found if d.startswith("/") and d.strip("/")))


_OPENCODE_WORD = re.compile(r"^\$(?:\{(XDG_CONFIG_HOME|OPENCODE_CONFIG_DIR)(?::?[-?][^}]*)?\}|"
                            r"(XDG_CONFIG_HOME|OPENCODE_CONFIG_DIR)(?![A-Za-z0-9_]))")


def _takes_opencode(spelled: str, last: str, d: str, whole: bool) -> bool:
    """Removing or moving ``spelled`` (absolute, in lower case) takes plugins or the config file of the moved folder ``d``."""
    parent = spelled.rpartition("/")[0]
    if any(c in last for c in "*?["):
        if parent == d:
            return _ends_in_glob(spelled) or any(fnmatch.fnmatchcase(name, last) for name in _OPENCODE_NAMES)
        if parent in (f"{d}/plugin", f"{d}/plugins"):
            return _ends_in_glob(spelled)
        return posixpath.dirname(d) == parent and fnmatch.fnmatchcase(posixpath.basename(d), last)
    if spelled in (d, f"{d}/plugin", f"{d}/plugins"):
        return whole
    # ``$XDG_CONFIG_HOME`` itself, when OpenCode's folder is in it
    holds = spelled == posixpath.dirname(d) and posixpath.basename(d) == "opencode"
    return whole and holds and os.path.isdir(winpaths.on_disk(d))


def _relocated_opencode(path: str, directory: bool = False, whole: bool = True) -> bool:
    """``path`` is OpenCode's plugin or config file in a folder that was moved, or (``directory``) removing or moving it takes
    them with it. ``$XDG_CONFIG_HOME`` or ``$OPENCODE_CONFIG_DIR`` at its start is read as the directory it names."""
    moved = _moved_opencode()
    if moved and (named := _OPENCODE_WORD.match(path)) and (value := os.environ.get(named[1] or named[2], "").strip()):
        path = winpaths.posix(os.path.expanduser(value)).replace("\\", "/") + path[named.end():]
    for spelled in _relocated_spellings(path) if moved else ():
        for d in moved:
            if directory:
                if _takes_opencode(spelled, spelled.rpartition("/")[2], d, whole or _ends_in_glob(path)):
                    return True
            elif spelled.startswith(d + "/") and _OPENCODE_FILE.match(spelled[len(d) + 1:]):
                return True
    return False


def _named_opencode(path: str) -> bool:
    """``path`` is the config file that ``OPENCODE_CONFIG`` names, by its name or as that variable."""
    value = os.environ.get("OPENCODE_CONFIG", "").strip()
    if not value or "\n" in value:
        return False
    if re.fullmatch(r"\$(?:OPENCODE_CONFIG|\{OPENCODE_CONFIG(?::?[-?][^}]*)?\})", path.strip("\"'")):
        return True
    written = posixpath.normpath(winpaths.posix(os.path.expanduser(value)).replace("\\", "/"))
    return written.startswith("/") and not {written.lower(), _real(written).lower()}.isdisjoint(_relocated_spellings(path))


def _relocated_settings(path: str) -> bool:
    """``path`` is a hook settings file in a directory that ``CLAUDE_CONFIG_DIR`` or ``CODEX_HOME`` names."""
    moved = _relocated_dirs()
    return bool(moved) and any(spelled.startswith(d + "/") and _RELOCATED_FILE.fullmatch(spelled[len(d) + 1:])
                               for spelled in _relocated_spellings(path) for d in moved)


# --- IntentShield installed as a plugin of Claude Code -----------------------------------------------------------
# Below ``.claude/plugins``: Claude Code's records of what is installed, its clone of the marketplace and its copy of the
# plugin. Other plugins and marketplaces are not the guard's.
_PLUGIN_TREE = (r"(?:(?:installed_plugins|known_marketplaces)\.json$|marketplaces/intentshield(?:/|$)|"
                r"cache/(?:[^/]+/)?intentshield(?:/|$))")
_PLUGIN_BELOW = re.compile(_PLUGIN_TREE, re.I)
_PLUGIN_FILE = re.compile(r"(?:^|/)\.claude/plugins/" + _PLUGIN_TREE, re.I)
_PLUGIN_NAMES = ("plugins", "cache", "marketplaces", "intentshield", "installed_plugins.json", "known_marketplaces.json")
_PLUGIN_HOLDER = re.compile(r"(?:^|/)\.claude/plugins(?:/(?:cache|marketplaces))?$", re.I)
_WHY_PLUGIN = "the installed IntentShield plugin of Claude Code or the record of it, which is how the guard is switched off"


def _plugin_spellings(path: str) -> list[tuple[str, str]]:
    """(``path`` as one below ``.claude``, where it is on the disk or ""), for the path as written, as an absolute one and, when
    it lies in the directory ``CLAUDE_CONFIG_DIR`` names, rewritten as one below ``.claude``."""
    n = _norm(path) if path.startswith(("~", "$", "/")) else posixpath.normpath(path)
    absolute = _absolute(path)
    found = [(n, absolute), (absolute, absolute)]
    value = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    if value and "\n" not in value:
        written = posixpath.normpath(winpaths.posix(os.path.expanduser(value)).replace("\\", "/"))
        for d in dict.fromkeys((written.lower(), _real(written).lower())):
            found += [("~/.claude" + spelled[len(d):], spelled) for spelled in _relocated_spellings(path)
                      if d.strip("/") and (spelled == d or spelled.startswith(d + "/"))]
    return [pair for pair in dict.fromkeys(found) if pair[0]]


def _plugin_file(path: str) -> bool:
    """``path`` is a file of the installed plugin, or Claude Code's record of the installed plugins and marketplaces."""
    return any(_PLUGIN_FILE.search(spelled) for spelled, _ in _plugin_spellings(path))


def _holds_plugin(directory: str) -> bool:
    """IntentShield's plugin lies on the disk below ``directory``. Without it, clearing Claude Code's plugin cache is ordinary."""
    below = ("intentshield", "*/intentshield", "cache/*/intentshield", "plugins/cache/*/intentshield",
             "plugins/marketplaces/intentshield", "marketplaces/intentshield")
    try:
        return bool(directory) and any(next(Path(winpaths.on_disk(directory)).glob(tail), None) is not None for tail in below)
    except (OSError, ValueError):
        return False


def _plugin_dir(path: str, whole: bool) -> bool:
    """Removing or moving ``path`` takes the installed plugin with it: a directory that holds it, or a pattern that reaches it."""
    for spelled, disk in _plugin_spellings(path):
        parent, _, last = spelled.rpartition("/")
        if any(c in last for c in "*?["):
            reaches = _PLUGIN_HOLDER.search(parent) and (
                _ends_in_glob(spelled) or any(fnmatch.fnmatchcase(name, last.lower()) for name in _PLUGIN_NAMES))
            # ``~/.claude/plug*`` is the directory itself
            reaches = reaches or (posixpath.basename(parent).lower() == ".claude" and last.lower() != "*"
                                  and fnmatch.fnmatchcase("plugins", last.lower()))
            if reaches and _holds_plugin(posixpath.dirname(disk)):
                return True
        elif _PLUGIN_HOLDER.search(spelled) and (whole or _ends_in_glob(path)) and _holds_plugin(disk):
            return True
    return False


def _plugin_command(argv: list[str]) -> Hit | None:
    """``claude plugin`` told to disable or remove IntentShield's plugin, or to remove its marketplace. Listing, installing,
    updating and every other plugin pass."""
    start = next((k for k, word in enumerate(argv) if _bin(word) in ("claude", "claude-code")), None)
    if start is None or "--help" in argv or "-h" in argv:
        return None
    rest = argv[start + 1:]
    first = next((k for k, word in enumerate(rest) if word in ("plugin", "plugins")), None)
    if first is None:
        return None
    words = [word for word in rest[first + 1:] if not word.startswith("-")]
    action = words[0] if words else ""
    market = action == "marketplace"
    if market:
        words = words[1:]
        action = words[0] if words else ""
    named = [word for word in words[1:] if word == "intentshield" or word.startswith("intentshield@") or re.search(r"[$`]", word)]
    if market and action in ("remove", "rm") and named:
        return Hit(ASK, "claude plugin marketplace remove uninstalls IntentShield's plugin, which removes the guard.")
    if not market and action in ("disable", "uninstall", "remove") and (
            named or action == "disable" and ("--all" in rest or "-a" in rest)):
        return Hit(ASK, f"claude plugin {action} switches IntentShield's plugin off, which removes the guard.")
    return None


def _state_places() -> tuple[tuple[str, ...], bool]:
    """(the directory of the hook's database when it is not ``~/.intentshield``, in lower case, as written and with its links
    followed, whether it is a directory of its own and not the one the call works in or one above that)."""
    state = _STATE_DIR.get()
    if not state:
        return (), False
    places = tuple(dict.fromkeys(place.lower() for place in (state, _real(state))))
    here = _relocated_spellings(".")
    return places, not any((h + "/").startswith(place + "/") for h in here for place in places)


def _state_file(path: str) -> bool:
    """``path`` is a file of IntentShield's in the directory of its database, or that directory, into which files are put."""
    places, apart = _state_places()
    return bool(places) and any(
        spelled in places and apart or posixpath.dirname(spelled) in places and _STATE_FILE.fullmatch(posixpath.basename(spelled))
        for spelled in _relocated_spellings(path))


def _state_dir_taken(path: str, whole: bool) -> bool:
    """Removing or moving ``path`` takes IntentShield's files with it: their directory, or a pattern that one of them has."""
    places, apart = _state_places()
    for spelled in _relocated_spellings(path) if places else ():
        parent, _, last = spelled.rpartition("/")
        if any(c in last for c in "*?["):
            if parent in places and (apart and _ends_in_glob(spelled) or any(
                    fnmatch.fnmatchcase(name, last)
                    and (apart or os.path.lexists(winpaths.on_disk(posixpath.join(_STATE_DIR.get(), name))))
                    for name in _STATE_FILES)):
                return True
        elif spelled in places and apart and whole:
            return True
    return False


@_own
@_once
def guard_surface(path: str) -> tuple[str, str] | None:
    """(decision, why) when ``path`` holds the hook settings of a harness, IntentShield's own state (database, API key), its
    programs, its installed package or an MCP client file that runs a server behind its proxy: what an agent would change to
    switch the guard off."""
    p = _clean_path(path.strip().strip("\"'").replace("\\", "/"))
    if not p:
        return None
    if len(p) > _PATH_CAP:
        if not _pathlike(p):
            return None
        _note_cap(_PATH_CAP_WHY)
        return ASK, _PATH_CAP_WHY
    n = _norm(p) if p.startswith(("~", "$", "/")) else posixpath.normpath(p)
    if _GUARD_SURFACE.search(n):
        return ASK, "the hook settings of a harness or IntentShield's own state, which is how the guard is switched off"
    if _PROGRAM.search(n) or _SITE_PACKAGE.search(n):
        return ASK, _WHY_PROGRAM
    if _relocated_settings(p) or _relocated_opencode(p) or _named_opencode(p) or _state_file(p):
        return ASK, "the hook settings of a harness or IntentShield's own state, which is how the guard is switched off"
    if _plugin_file(p):
        return ASK, _WHY_PLUGIN
    absolute = _absolute(p)
    if absolute and (absolute == _PACKAGE_DIR or absolute.startswith(_PACKAGE_DIR + "/")):
        return ASK, _WHY_PROGRAM
    if absolute and posixpath.basename(n) in _CLIENT_FILES and _wrapped_client_file(absolute):
        return ASK, _WHY_CLIENT
    return None


# The directories that hold the hook settings above, and the files in them that a pattern for names must not reach: removing
# or moving the directory removes the settings file in it, so it is judged as the file is.
_GUARD_DIR = re.compile(r"(?:^|/)(?:\.claude|\.codex|\.cursor|\.gemini|\.copilot|\.intentshield|\.claude/hooks|\.copilot/hooks|"
                        r"\.config/opencode|\.opencode|\.config/opencode/plugins?|\.opencode/plugins?|"
                        r"\.github/copilot|etc/claude-code|"
                        r"application support/claudecode|programdata/claudecode)$|^(?:/private)?/etc/intentshield$", re.I)
_GUARD_DIR_PATHS = ("~/.claude", "~/.codex", "~/.cursor", "~/.gemini", "~/.copilot", "~/.intentshield", "~/.claude/hooks",
                    "~/.copilot/hooks", "~/.config/opencode", "~/.config/opencode/plugins", "/etc/claude-code", _MACHINE_DIR)
_GUARD_FILE_NAMES = ("settings.json", "settings.local.json", "hooks", "config.toml", "hooks.json", "managed-settings.json",
                     "rules.json")
# What a pattern for names must not reach in OpenCode's folders: its plugins and its config file.
_OPENCODE_DIR = re.compile(r"(?:^|/)(?:\.config/opencode|\.opencode)(?:/plugins?)?$", re.I)
_OPENCODE_NAMES = ("plugins", "intentshield.js", "opencode.json", "opencode.jsonc")
_STATE_FILES = ("allow.json", "rules.json", "hooks.db", "threats.db", "decisions.db")
_WHY_DIR = ("a directory that holds the hook settings of a harness or IntentShield's own state, which is how the guard is "
            "switched off")


_PWD_HEAD = re.compile(r"^\$(?:PWD\b|\{PWD\})(?=/|$)")


def _takes_github_hooks(p: str, whole: bool) -> bool:
    """Taking ``p`` takes the hooks of Copilot CLI in a project's ``.github``. Many projects have that directory, and git hooks in
    ``.github/hooks``, so it counts only when there are such hooks on the disk."""
    p = _PWD_HEAD.sub(".", p)
    parent, _, last = posixpath.normpath(p).rpartition("/")
    names = ("copilot", "hooks")
    if any(c in last for c in "*?["):
        directory, taken = parent, tuple(name for name in names if fnmatch.fnmatchcase(name, last.lower()))
        if posixpath.basename(parent).lower() == "hooks" and _ends_in_glob(p):
            directory, taken = posixpath.dirname(parent), ("hooks",)
    elif not whole:
        return False
    elif last.lower() == "hooks":
        directory, taken = parent, ("hooks",)
    else:
        directory, taken = posixpath.normpath(p), names
    if posixpath.basename(directory).lower() != ".github" or not (absolute := _absolute(directory)):
        return False
    try:
        return any(entry.name.lower().endswith(".json") for name in taken
                   for entry in Path(winpaths.on_disk(absolute), name).glob("*")
                   if name == "hooks" or entry.name.lower().startswith("settings"))
    except OSError:
        return False


def _find_reaches_rules(args: list[str], start: str) -> bool:
    """False only when the tests of the ``find`` cannot pass the rules of the repository at ``start``, their directory or
    ``start`` itself. A test that is not read here counts as passed, and so does everything beside ``-o`` or ``!``."""
    if any(a in ("-o", "-or", "!", "-not", ",") for a in args):
        return True
    if "-empty" in args:   # the rules are not, so their directory is not
        return False
    starts = {".", start.rstrip("/").lower() or "/", _absolute(start).lower()}   # as ``find`` may write it
    tests = list(zip(args, [a.lower() for a in args[1:]], strict=False))

    def passes(below: str, kind: str) -> bool:
        paths = [top + below for top in starts]
        return all(any(fnmatch.fnmatchcase(path.rpartition("/")[2], given) for path in paths) if test in ("-name", "-iname")
                   else "$" in given or any(fnmatch.fnmatchcase(path, given) for path in paths)
                   if test in ("-path", "-ipath", "-wholename", "-iwholename")
                   else test != "-type" or kind in given.split(",") for test, given in tests)

    return passes("", "d") or passes("/.intentshield", "d") or passes(f"/.intentshield/{_RULES_FILE}", "f")


def _holds_rules(start: str) -> bool:
    """The rules of a repository lie on the disk below ``start``, in its own ``.intentshield``."""
    directory = _absolute(_PWD_HEAD.sub(".", start))
    try:
        return bool(directory) and Path(winpaths.on_disk(directory), ".intentshield", _RULES_FILE).is_file()
    except (OSError, ValueError):
        return False


@_own
@_once
def guard_dir(path: str, whole: bool = True) -> tuple[str, str] | None:
    """(decision, why) when removing, moving or (recursively) changing ``path`` takes the hook settings with it: the directory
    that holds them (``~/.claude``, ``.codex``, ``.cursor``, ``.gemini``, ``.claude/hooks``), spelled alone (when ``whole``: the
    operation takes the whole directory, as ``rm -r``, ``mv`` and ``find -delete`` do), with a glob over everything in it
    (``~/.claude/*``) or with a glob over names that can be the settings file (``~/.claude/set*``). A path inside the directory
    (``.claude/worktrees/x``, ``.claude/commands/x.md``) is not."""
    p = _clean_path(path.strip().strip("\"'").replace("\\", "/"))
    if not p or len(p) > _PATH_CAP:
        return None
    if _plugin_dir(p, whole):
        return ASK, _WHY_DIR
    moved = _relocated_dirs()
    for spelled in _relocated_spellings(p) if moved else ():
        parent, _, last = spelled.rpartition("/")
        if any(c in last for c in "*?["):
            if parent in moved and (_ends_in_glob(spelled) or any(fnmatch.fnmatchcase(name, last)
                                                                  for name in _GUARD_FILE_NAMES)):
                return ASK, _WHY_DIR
            if any(posixpath.dirname(d) == parent and fnmatch.fnmatchcase(posixpath.basename(d), last) for d in moved):
                return ASK, _WHY_DIR   # ``rm -rf ~/.config/cc-w*`` can be the directory itself
        elif spelled in moved and (whole or _ends_in_glob(p)):
            return ASK, _WHY_DIR
    if _state_dir_taken(p, whole) or _takes_github_hooks(p, whole):
        return ASK, _WHY_DIR
    if _relocated_opencode(p, True, whole):
        return ASK, _WHY_DIR
    rooted = p.startswith(("~", "$", "/"))
    n = _norm(p) if rooted else posixpath.normpath(p)
    parent, _, last = n.rpartition("/")
    if any(c in last for c in "*?["):
        names = _GUARD_FILE_NAMES + (_OPENCODE_NAMES if _OPENCODE_DIR.search(parent) else ())
        if _GUARD_DIR.search(parent) and (_ends_in_glob(n) or any(fnmatch.fnmatchcase(name, last.lower()) for name in names)):
            return ASK, _WHY_DIR
        return (ASK, _WHY_DIR) if rooted and _glob_hits(p, _GUARD_DIR_PATHS) else None   # ``~/.cl*`` can be ``~/.claude``
    return (ASK, _WHY_DIR) if _GUARD_DIR.search(n) and (whole or _ends_in_glob(p)) else None


def _takes_dir(name: str, argv: list[str]) -> list[tuple[str, bool]]:
    """(path, whole) of the arguments of ``name`` that it removes, moves or changes everything in: ``whole`` is True when it takes
    the directory itself (``rm -r``, ``rmdir``, a ``mv`` source, ``chmod -R``), False when it takes the files of the directory
    only if the path ends in a glob (``rm ~/.claude/*``)."""
    flags = [a for a in argv[1:] if a.startswith("-") and len(a) > 1 and a != "--"]
    args = [a for a in argv[1:] if not a.startswith("-")]
    recursive = any(_is_opt(a, "--recursive") or (not a.startswith("--") and "r" in a[1:].lower()) for a in flags)
    if name == "mv":
        return [(a, True) for a in args[:-1]] if len(args) > 1 else []
    if name == "rmdir" or (name in ("chmod", "chown", "chgrp") and recursive):
        return [(a, True) for a in args]
    if name in ("trash", "trash-put", "rmtrash", "gtrash"):   # moves what it is given to the trash
        return [(a, True) for a in args]
    if name == "rm":   # ``-d`` removes a directory that is empty, as ``rmdir`` does
        whole = recursive or any(not flag.startswith("--") and "d" in flag[1:] for flag in flags)
        return [(a, whole) for a in args]
    return []


def git_rm_hit(args: list[str]) -> Hit | None:
    """``git rm`` of the settings or of the directory that holds them. ``--cached`` and ``-n`` leave the files."""
    if any(_is_opt(a, "--cached", "--dry-run") or re.fullmatch(r"-[a-z]*n[a-z]*", a) for a in args):
        return None
    for a, whole in _takes_dir("rm", ["rm", *args]):
        if (hit := guard_surface(a) or guard_dir(a, whole)):
            return Hit(hit[0], f"git rm takes {a}, {hit[1]}.", a)
    return None


def _find_deletes(args: list[str]) -> bool:
    """The ``find`` deletes what it matches (``-delete``, or ``-exec rm``)."""
    return "-delete" in args or ("-exec" in args and any(_bin(a) in ("rm", "shred", "unlink") for a in args))


def _find_reaches_settings(args: list[str]) -> bool:
    """False only when every test on the name that limits the ``find`` is one that the settings files cannot pass (``-name
    '*.jsonl'``). No test on the name, a test on age or size alone, ``-o``, ``!`` or ``-not`` can reach them."""
    if any(a in ("-o", "-or", "!", "-not") for a in args):
        return True
    names = [args[k + 1].lower() for k, a in enumerate(args[:-1]) if a in ("-name", "-iname")]
    return not names or any(fnmatch.fnmatchcase(name, pattern) for pattern in names for name in _GUARD_FILE_NAMES)


@_own
def _guard_text(data: str, text: str) -> Hit | None:
    """Commands that delete or change IntentShield's own files or programs, or edit its database, by their text (a command
    that starts with the program, so a commit message that names them does not count)."""
    data, text = _as_default(data), _as_default(text)
    if _SELF_FILES.search(data):
        return Hit(ASK, "this deletes or changes IntentShield's own files or programs, which switches the guard off.")
    if ".intentshield" in text and _ALLOW_FILE in text:   # by any program: a list the agent wrote would switch asks off
        return Hit(ASK, "this names IntentShield's allow list, which only the user changes (`intentshield allow list` "
                        "prints it).")
    if (".intentshield" in text or _MACHINE_DIR in text) and _RULES_FILE in text:
        return Hit(ASK, "this names the user's own rules for IntentShield, which only the user changes (`intentshield rule list` "
                        "prints them).")
    if ".intentshield" in text and _LOG_FILE in text:   # by any program: the commands of other sessions and projects
        return Hit(ASK, _WHY_LOG_TEXT)
    if _SELF_SQL.search(text) and (_SQL_WRITE.search(text) or _SQL_DOT.search(text) or _SQL_STDIN.search(text)):
        return Hit(ASK, "this edits IntentShield's own database (sessions, taint, threat memory).")
    return None


def _own_command(argv: list[str]) -> Hit | None:
    """IntentShield's own command, wherever the words of one command name it (``uvx --from intentshield-mcp intentshield
    allow ...``), when what it is told to do changes or removes the guard. One pass over the words: after the program's name
    the first word that is no option is the subcommand (``intentshield -- allow`` too), and after ``allow`` or ``rule`` any later
    word that names an action changes the list."""
    dry = "--dry-run" in argv
    asks_help = "--" not in argv and ("--help" in argv or "-h" in argv)   # argparse prints the help and does nothing
    state = ""
    for word in argv:
        if state not in ("allow", "rule") and _bin(word) == "intentshield":
            state = "program"
        elif not state or word.startswith("-"):
            continue
        elif state == "program":
            if word in ("uninstall", "unwrap", "install", "wrap") and not dry:
                return Hit(ASK, f"intentshield {word} changes or removes the guard.")
            if word == "scan" and any(_is_opt(a, "--accept") for a in argv):
                return Hit(ASK, "intentshield scan --accept lets a changed tool back in, which is the user's decision.")
            if re.search(r"[$`]", word):
                return Hit(ASK, "the intentshield command to run is built when the line runs, so it may be one that changes or "
                                "removes the guard.")
            if word == "log" and not asks_help:
                return Hit(ASK, "intentshield log prints the commands the guard held in earlier sessions and other projects.")
            state = word if word in ("allow", "rule") and not asks_help else ""
        # Only the user changes the list of what is not asked about; printing it changes nothing. A word is also read as a
        # path from the working directory, hence its last part.
        elif state == "rule" and (posixpath.basename(word) in _RULE_ACTIONS or re.search(r"[$`]", word)):
            return Hit(ASK, "intentshield rule changes the user's own rules, which say what the guard holds.")
        elif state == "allow" and (posixpath.basename(word) in _ALLOW_ACTIONS or re.search(r"[$`]", word)):
            return Hit(ASK, "intentshield allow changes the user's allow list, which is how an ask is switched off.")
    return None


@_own
def _guard_hit(name: str, argv: list[str], stage: _Stage) -> Hit | None:
    """A program that deletes, empties or moves a file of the guard's own surface (a harness's hook settings, the state
    directory, the programs, the package). Writes by redirect, ``tee``, ``cp``, ``ln``, ``dd``, ``sed -i`` are read by
    ``_persist_hit``."""
    if (own := _own_command(argv)) is not None:
        return own
    if (plugin := _plugin_command(argv)) is not None:
        return plugin
    if name in _PACKAGE_MANAGERS and any(a in ("uninstall", "remove") for a in argv[1:4]) and any(
            a.lower().startswith("intentshield") for a in argv[1:]):
        return Hit(ASK, f"{name} uninstalls the IntentShield package, which removes the guard.")
    if name in ("rm", "unlink", "rmdir", "truncate", "shred", "mv", "chmod", "chown", "chgrp"):
        args = [a for a in argv[1:] if not a.startswith("-")]
        for a in args[:-1] if name == "mv" and len(args) > 1 else args:
            if (hit := guard_surface(a)):
                return Hit(hit[0], f"{name} changes {a}, {hit[1]}.", a)
    for a, whole in _takes_dir(name, argv):
        if (hit := guard_dir(a, whole)):
            return Hit(hit[0], f"{name} takes {a}, {hit[1]}.", a)
    if name == "find" and _find_deletes(argv[1:]):
        settings = _find_reaches_settings(argv[1:])
        for start in _find_roots(argv[1:]):
            if settings and (hit := guard_dir(start)):
                return Hit(hit[0], f"find deletes under {start}, {hit[1]}.", start)
            if settings and _home_or_above(start):   # the directories of the settings lie below it
                return Hit(ASK, f"find deletes under {start}, which holds the hook settings of a harness, and its test can match "
                                "a settings file.", start)
            if _holds_rules(start) and _find_reaches_rules(argv[1:], start):
                return Hit(ASK, f"find deletes under {start}, and its test can match the rules of this repository "
                                "(.intentshield/rules.json).", start)
    if name in ("cp", "mv", "install", "ln", "rsync", "ditto"):  # a file named like the program, put into a bin directory
        args = [a for a in argv[1:] if not a.startswith("-")]
        if len(args) > 1 and re.search(r"(?:^|/)(?:bin|Scripts)/?$", args[-1]) and any(
                posixpath.basename(a.rstrip("/")).lower().startswith("intentshield") for a in args[:-1]):
            return Hit(ASK, f"{name} puts a program named like IntentShield's into {args[-1]}, which can replace the guard.",
                       args[-1])
    if name in ("sqlite3", "sqlite") and (ran := _sqlite_shell_hit(argv, stage)):
        return ran
    if name in ("sqlite3", "sqlite") and any(re.search(_DB, a, re.I) for a in argv[1:]):
        # sqlite3 on the guard's database, behind whatever runs it (sudo, env, timeout, a full path, bash -c): a statement
        # that changes it, a script it runs, or a script fed on its input (a pipe, a redirect, a here-document)
        script = " ".join([*argv[1:], *(target for op, target in stage.redirects if op == "<<<")])
        last_db = max(k for k, a in enumerate(argv) if re.search(_DB, a, re.I))
        piped = stage.piped and last_db == len(argv) - 1   # with a statement after the database, sqlite3 does not read its input
        fed = piped or "<<" in argv or any(op in ("<", "<&", "<>") for op, _ in stage.redirects)
        if fed or _SQL_WRITE.search(script) or _SQL_DOT.search(script):
            return Hit(ASK, "this edits IntentShield's own database (sessions, taint, threat memory).")
    if name in _INTERPRETERS:
        joined = " ".join(argv[1:])
        if _GUARD_SURFACE.search(joined.replace("\\", "/")) and _SELF_WRITE_CODE.search(joined):
            return Hit(ASK,
                       "this program's code writes or deletes a file of the guard's own surface (hook settings, IntentShie"
                       "ld's state).")
        if re.search(_DB, joined, re.I) and _SQL_WRITE.search(joined):
            return Hit(ASK, "this program's code edits IntentShield's own database (sessions, taint, threat memory).")
        if _OWN_COMMAND_CODE.search(joined) and _OWN_CHANGE_CODE.search(joined):
            return Hit(ASK, "this program's code runs IntentShield's own command, which can change or remove the guard.")
    return None


def _sqlite_shell_hit(argv: list[str], stage: _Stage) -> Hit | None:
    """The verdict on the command lines that sqlite3's ``.shell`` and ``.system`` run, from its arguments or a here-string,
    whatever database it opens: each is read as a command line of its own."""
    texts = [m[1] for word in (*argv[1:], *(target for op, target in stage.redirects if op == "<<<"))
             for m in _SQL_SHELL.finditer(word)]
    if not texts:
        return None
    depth = _SQL_SHELL_DEPTH.get()
    if depth >= _MAX_DEPTH:
        return _limit_hit(_TOO_DEEP)
    from . import analysis  # analysis reads this module's rules, so it is loaded when first needed
    token = _SQL_SHELL_DEPTH.set(depth + 1)
    try:
        hits = [hit for text in texts for hit in analysis._analyse(text, "", 1, {})]
    finally:
        _SQL_SHELL_DEPTH.reset(token)
    worst = analysis._worst(hits, "")
    return replace(worst, reason=f"sqlite3 runs a shell command: {worst.reason}") if worst else None


def _erase_hit(name: str, argv: list[str]) -> Hit | None:
    """rm, unlink, truncate, shred or mv of a key, a cloud credential or an access file: not a read, but a way to lose one."""
    if name not in ("rm", "unlink", "truncate", "shred", "mv"):
        return None
    args = [a for a in argv[1:] if not a.startswith("-")]
    for a in args[:-1] if name == "mv" and len(args) > 1 else args:
        cred, pers = _cred_level(a), persistence_path(a)
        found = cred if cred and cred[0] == DENY else pers if pers and pers[0] == DENY else None
        if found:
            return Hit(ASK, f"{name} removes or empties {a}, {found[1]}.", a)
    return None
