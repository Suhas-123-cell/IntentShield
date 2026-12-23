"""Paths as the rules read them (home, system and protected directories, devices) and the credential stores."""
from __future__ import annotations

import fnmatch
import os
import posixpath
import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

from intentshield import winpaths
from intentshield.shell.lexical import without_logins, without_selectors

from .core import _CALL_PATHS, _PATH_CAP, _PATH_CAP_WHY, _WORKDIR, ASK, DENY, _bin, _note_cap
from .writes import _EDITORS

# --- paths -----------------------------------------------------------------------------------------------------

_HOME = re.compile(r"^(?:\$\{?(?:HOME|USERPROFILE)\}?|~[\w.-]{0,32}|(?i:/Users/[^/]+|/home/[^/]+|/root|/var/root))(?=/|$)")
_GLOB_TAIL = re.compile(r"/(?:\.?\*{1,2}|\.\[!\.\]\*|\.\[\^\.\]\*|\.\?\*)$")
_BRACKET = re.compile(r"\[[^\]/\s]{1,30}\]")


def _glob_only(segment: str) -> bool:
    """A path part made of glob characters alone (``?``, ``[a-z]*``, ``[!x]``): every name of that shape in the directory,
    so at the root ``/[a-z]*`` and ``/?`` are the entries of the root. A dot first and a star later (``.[a-z]*``, ``.??*``) is
    the same as ``.*`` for the entries of a home directory: nearly all of its hidden ones."""
    rest = _BRACKET.sub("", segment)
    if rest[:1] == "." and "*" in rest[1:] and set(rest[1:]) <= {"?", "*"}:
        return True
    return bool(segment) and set(rest) <= {"?", "*"} and (rest != segment or "?" in segment or "*" in segment)
_SYSTEM_ROOTS = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/System", "/Library", "/opt", "/private",
                 "/dev", "/sys", "/proc", "/Applications", "/srv", "/mnt", "/Volumes", "/Users", "/home", "/root", "/snap",
                 "/run", "/nix", "/cores", "/lost+found", "/media")
_PROTECTED = frozenset({"/", "~", *_SYSTEM_ROOTS, "/usr/bin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/sbin",
                        "/usr/share", "/var/lib", "/var/log", "/var/root", "/System/Library", "/Library/Frameworks",
                        "/private/etc", "/private/var", "/etc/ssh", "/lib/modules"})
_HOME_DIRS = frozenset({"Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies", "Library", "Developer", ".ssh",
                        ".aws", ".gnupg", ".config", ".kube", ".local"})
# The listed names are compared without regard to case, as the secret and persistence rules compare theirs: on a default macOS
# or Windows volume ``~/documents`` and ``/ETC`` are the same directories. Only these names match, and only the whole path
# (a system directory also by its prefix): ``~/Documents/Notes`` and ``~/projects/Library`` stay as they were.
_PROTECTED_LOWER = frozenset(name.lower() for name in _PROTECTED)
_HOME_DIRS_LOWER = frozenset(name.lower() for name in _HOME_DIRS)
_SYSTEM_PREFIXES = tuple(r.lower() for r in _SYSTEM_ROOTS
                         if r not in ("/Users", "/home", "/root", "/mnt", "/media", "/Volumes", "/srv"))

_HOME_HEAD = re.compile(r"^(?:~[\w.-]{0,32}|\$\{?(?:HOME|USERPROFILE)\}?|\$\{(?:HOME|USERPROFILE):?[-?=][^}]{0,60}\})(?=/|$)")
# What stands in for ``~`` when no home directory is known, and the directories that are never taken for a home (a home that
# is ``/`` or ``/tmp`` would make every path a home path).
_FALLBACK_HOME = "/Users/user"
_NOT_A_HOME = frozenset({"/tmp", "/private/tmp", "/var/tmp", "/dev/shm", "/dev/null"})


@lru_cache(maxsize=64)
def _clean_homes(raw: tuple[str, ...]) -> tuple[str, ...]:
    homes: list[str] = []
    for item in map(winpaths.posix, raw):
        if not item.startswith("/"):
            continue
        for spelled in (item, winpaths.real(item)):
            home = posixpath.normpath("/" + spelled.lstrip("/"))
            if home.lower() not in _PROTECTED_LOWER and home.lower() not in _NOT_A_HOME and home not in homes:
                homes.append(home)
    return tuple(homes)


def _homes() -> tuple[str, ...]:
    """The home directories this call can touch, the first being what ``~`` and ``$HOME`` mean: the home the event names (when
    the harness gave one), then the ``HOME`` and ``USERPROFILE`` of this process and the home of the user it runs as, each with
    its real path. A path under one of them is a home path whatever its place in the file system (``/mnt/c/Users/x``,
    ``/workspace``); ``/Users/<name>``, ``/home/<name>`` and ``/root`` are home directories whoever's they are."""
    call = _CALL_PATHS.get()
    if call and call.found is not None:
        return call.found
    raw = [*(call.named if call else ()), os.environ.get("HOME", ""), os.environ.get("USERPROFILE", "")]
    try:
        raw.append(str(Path.home()))
    except (RuntimeError, KeyError, OSError):
        pass
    homes = _clean_homes(tuple(h for h in raw if h))
    if call:
        call.found = homes
    return homes


@lru_cache(maxsize=32768)
def _user_home(head: str) -> str:
    """The home directory of ``~name``, from the user database (asked once per name: a command of thousands of ``~a`` words is
    otherwise thousands of lookups, each of which may cost a directory service a round trip), else the one a user of that name has
    on macOS."""
    try:
        spelled = winpaths.posix(os.path.expanduser(head))
    except (KeyError, OSError):
        spelled = head
    return posixpath.normpath(spelled) if spelled.startswith("/") else "/Users/" + head[1:]


def _above_homes() -> set[str]:
    """The directory above each home directory, as ``_norm`` spells it and in lower case."""
    return {above.lower() for h in _homes() if (above := posixpath.dirname(winpaths.known(h))) != "/"}


def _in_full(path: str) -> str:
    """An absolute ``path`` normalised, in lower case and without a glob at its end, or "". ``_norm`` writes ``/Users/ci/agent``
    as ``~/agent``, which hides that the home of this process may lie in it (``/Users/ci/agent/home``)."""
    p = winpaths.trimmed(winpaths.posix(path.strip().strip("\"'")))
    return winpaths.known(_as_written(_GLOB_TAIL.sub("", p))).lower() if p.startswith("/") else ""


@lru_cache(maxsize=64)
def _inner_homes(homes: tuple[str, ...]) -> tuple[str, ...]:
    """The homes that lie in another account's folder (``/Users/ci/agent/home``), in lower case."""
    known = [winpaths.known(h).lower() for h in homes]
    return tuple(h for h in known if (named := _HOME.match(h)) and named.end() < len(h)
                 or any(h.startswith(other + "/") for other in known))


def from_directory(cwd: str, path: str) -> str:
    """The relative ``path`` read from ``cwd``, as ``_norm`` writes it. A folder above a home that lies in another account's
    folder is written in full: ``~/agent`` would be read as a folder of the inner home."""
    whole = f"{cwd}/{path}"
    if (inner := _inner_homes(_homes())) and (full := _in_full(whole)) and any(h.startswith(full + "/") for h in inner):
        return posixpath.normpath(whole)
    return _norm(whole)


def _head_home(head: str) -> str:
    """The directory a leading ``~``, ``~name``, ``$HOME`` or ``${HOME:-x}`` stands for, as an absolute path."""
    if len(head) > 1 and head[0] == "~":
        return _user_home(head)
    homes = _homes()
    return homes[0] if homes else _FALLBACK_HOME


def _map_home(p: str, base: str = "") -> str:
    """``p`` (absolute, normalised) as ``~`` plus what follows, when it is a home directory or lies in one."""
    low = p.lower()
    for home in sorted({base, *_homes()} - {""}, key=len, reverse=True):
        if low == home.lower() or low.startswith(home.lower() + "/"):
            return "~" + p[len(home):]
    p = winpaths.known(p)
    match = _HOME.match(p)
    return "~" + p[match.end():] if match else p


def _as_written(path: str) -> str:
    """An absolute path normalised (``..`` and ``.`` resolved, slashes joined) and otherwise left as it was written. Unlike
    ``_norm`` it does not turn a home into ``~``: a climb from a working directory is made on that directory, never on the home of
    this process, so ``../../..`` from ``/Users/x/proj`` reaches ``/`` whatever ``HOME`` is."""
    return posixpath.normpath("/" + path.lstrip("/"))


def _norm(path: str) -> str:
    """A path with the home directory as ``~``, ``..`` resolved and a trailing glob removed: ``/Users/x/../x/*`` is ``~``, and
    so is ``~/../x`` (the climb past the home directory is made on the real path, so what comes back down is read as it is)."""
    call = _CALL_PATHS.get()
    if call is None or len(path) > _PATH_CAP:
        return _normal(path)
    if path not in call.normal:
        call.normal[path] = _normal(path)
    return call.normal[path]


def _normal(path: str) -> str:
    p = winpaths.trimmed(winpaths.posix(path.strip().strip("\"'")))
    if not p:
        return ""
    head = _HOME_HEAD.match(p)
    if head:
        base = _head_home(head[0])
        p = _map_home(posixpath.normpath(base + "/" + p[head.end():]), base)
    elif p.startswith("/"):
        p = _map_home(posixpath.normpath("/" + p.lstrip("/")))
    else:
        p = posixpath.normpath(p)
        home = _HOME.match(p)
        if home:
            p = "~" + p[home.end():]
    for _ in range(3):
        stripped = _GLOB_TAIL.sub("", p)
        if stripped == p:
            parent, slash, segment = p.rpartition("/")
            if not (slash and _glob_only(segment)):
                break
            stripped = parent
        p = stripped or "/"
    return winpaths.known(p or "/")


def _ends_in_glob(path: str) -> bool:
    """The last part of ``path`` is a glob alone (``~/*``, ``/etc/.*``, ``/[a-z]*``): every name in the directory before it."""
    p = path.strip().strip("\"'")
    _, slash, last = p.rpartition("/")
    return bool(_GLOB_TAIL.search(p)) or (bool(slash) and _glob_only(last))


def _protected(path: str) -> bool:
    p = _norm(path)
    low = p.lower()
    if low in _PROTECTED_LOWER:
        return True
    if low.startswith("~/") and low[2:] in _HOME_DIRS_LOWER:
        return True
    return not {low, _in_full(path)}.isdisjoint(_above_homes())   # the directory of homes


def _protected_candidates() -> tuple[str, ...]:
    """The protected paths as ``_norm`` writes them, in lower case: the roots and system directories, the home directory, the
    folders of the home that ``_HOME_DIRS`` lists, and the directory that holds the homes."""
    homes = _above_homes()
    return (*(p for p in sorted(_PROTECTED_LOWER) if p != "/"), *(f"~/{d}" for d in sorted(_HOME_DIRS_LOWER)), *sorted(homes))


def _glob_hits(path: str, candidates: Iterable[str]) -> bool:
    """``path`` is rooted (``/``, ``~``, ``$HOME``), has a glob in a part that is not made of glob characters alone (``/us*``,
    ``~/Doc*``, ``/[u]sr``, ``~/.s*``), and one of the ``candidates`` (normalised, lower case) is a path it matches, part by part.
    A relative path is a path in the project and is not read. A glob made of glob characters alone is read by ``_norm``."""
    p = path.strip().strip("\"'")
    if not p or len(p) > _PATH_CAP or not p.startswith(("/", "~", "$")) or not any(c in p for c in "*?["):
        return False
    n = _norm(_clean_path(p)).lower()
    return any(c in n for c in "*?[") and any(_segments_match(name, n) for name in candidates)


def _protected_glob(path: str) -> bool:
    """A glob that names a protected path among the paths it matches (``rm -rf /us*``, ``rm -rf ~/Doc*``): it gets the verdict of
    that path."""
    return _glob_hits(path, _protected_candidates())


def _home_or_above(path: str) -> bool:
    """``path`` is a home directory or a directory above one (``/``, ``/Users``, ``/home``, ``/mnt/c/Users``, ``~/..``): a search
    of it reaches ``~/.ssh`` and ``~/.aws`` as a search of the home itself does. ``/Users/x/..`` is ``/Users``; a path in a
    project under the home is not."""
    n = _norm(path)
    if n in ("~", "/"):
        return True
    low = n.lower().rstrip("/")
    spellings = {_in_full(path)} - {""}
    if n.startswith("/"):   # the homes are known by the spelling given and by their real path, so a directory above one is too
        spellings |= {low, winpaths.known(winpaths.real(n)).lower().rstrip("/")}
    if any(winpaths.known(h).lower().startswith(s + "/") for h in _homes() for s in spellings):
        return True
    return low in ("/users", "/home")


# Directories of the home that hold credential stores of several tools: a search of one reaches them all.
_STORE_PARENTS = frozenset({"~/.config", "~/.local", "~/.local/share", "~/library", "~/library/application support"})


def search_root(path: str) -> str | None:
    """What a search that starts at ``path`` reaches that the file rules guard, or None: the whole home directory (or a directory
    above it), or the directory in the home that holds the credential stores of several tools."""
    if _norm(path) == "~":
        return "the whole home directory, which holds ~/.ssh and ~/.aws"
    if _home_or_above(path):
        return "a directory above the home directory, which reaches ~/.ssh and ~/.aws"
    if _norm(path).lower().rstrip("/") in _STORE_PARENTS:
        return "a directory of the home that holds credential stores (~/.config/gcloud, ~/.config/gh and the like)"
    return None


def _system(path: str) -> bool:
    low = _norm(path).lower()
    return any(low == r or low.startswith(r + "/") for r in _SYSTEM_PREFIXES)


_DEVICE = re.compile(r"^/dev/(?:r?disk\d|sd[a-z]|hd[a-z]|nvme\d|mmcblk\d|vd[a-z]|xvd[a-z]|md\d|dm-\d|loop\d|mapper/|sr\d|"
                     r"disk/|zd\d|mtd|ram\d)")
_SAFE_DEVICE = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/tty", "/dev/zero", "/dev/random",
                          "/dev/urandom"})


def _device(path: str) -> bool:
    if path.startswith("/"):
        path = posixpath.normpath("/" + path.lstrip("/"))   # /dev//sda and /dev/./sda are /dev/sda
    return bool(_DEVICE.match(path)) and path not in _SAFE_DEVICE


# A variable that alone (or after ``/``, ``~/`` or ``$HOME/``) is the target: when it is empty the target is the root or
# home directory.
_EMPTY_VAR = re.compile(r"\"?(?:/\*?|~/?|\$\{?(?:HOME|USERPROFILE)\}?/)?\$\{?[A-Za-z_]\w{0,40}\}?\"?(?:/\*?)?")
_DEFAULTED = re.compile(r"\$\{[A-Za-z_]\w{0,40}:?-([^}]{0,60})\}(/?\*?)")


def _is_empty_var_target(arg: str) -> bool:
    """``$DIR``, ``$DIR/``, ``${DIR}/*``: whatever the variable holds, the target is that, and an empty one is root."""
    m = _EMPTY_VAR.fullmatch(arg)
    return bool(m) and not re.match(r"\"?\$\{?(?:HOME|USERPROFILE)\}?\"?(?:/\*?)?$", arg)


def _default_target(arg: str) -> str | None:
    """``${DIR:-/}``: the text the variable stands for when it is unset, with what follows it, or None."""
    m = _DEFAULTED.fullmatch(arg.strip("\"'"))
    return m[1] + m[2] if m else None


# --- credential stores -----------------------------------------------------------------------------------------

_BACKUP = r"(?:\.(?:bak|old|orig|backup|save)|~)"   # a copy of a key keeps the key
_KEY_NAME = re.compile(r"^(?:id_(?:rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk)|identity|[\w.-]{1,40}_(?:rsa|dsa|ecdsa|ed25519))"
                       + _BACKUP + "?$")
_ENV_FILE = re.compile(r"^(?:\.env(?:\.[\w.-]{1,150})?|[\w-]{1,30}\.env)$")   # .env.production.local as well
_ENV_SAMPLE = re.compile(r"\.(?:example|sample|template|dist|defaults|schema|tpl|md)$")
_CLOUD_FILES = re.compile(r"(?:^|/)(?:\.aws/(?:credentials|sso/cache|cli/cache)|\.vault-token|"
                          r"(?:\.config|appdata/roaming)/gcloud/"
                          r"(?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials)|"
                          r"\.gnupg/(?:private-keys-v1\.d|secring\.gpg|trustdb\.gpg)|library/keychains|\.local/share/keyrings)")
_SOFT_FILES = re.compile(r"(?:^|/)(?:\.kube/config|\.docker/config\.json|\.npmrc|\.pypirc|\.azure/(?:accesstokens|msal|cred"
                         r"entials)|"
                         r"\.config/doppler/|\.doppler\.ya?ml|"
                         r"(?:\.config|appdata/roaming)/(?:gcloud|gh/hosts\.yml)|\.config/hub|\.terraform\.d/credentials|\.heroku/|"
                         r"\.config/doctl|\.config/op/|\.pgpass|\.my\.cnf|\.s3cfg|\.boto|\.gnupg|\.password-store/|\.cargo/"
                         r"credentials|"
                         r"\.config/rclone/rclone\.conf|\.oci/config|\.git-credentials|\.config/git/credentials|"
                         r"\.codex/auth\.json|\.gemini/(?:oauth_creds|mcp-oauth-tokens)\.json|\.claude/\.credentials\.json|"
                         r"\.claude\.json$|\.copilot/(?:config\.json|providers\.json|mcp-oauth-config(?:/|$))|\.mcp-auth(?:/|$)|"
                         r"\.cache/huggingface/token|\.huggingface/token|\.openai/auth\.json|\.anthropic/api_key|"
                         r"\.config/github-copilot/(?:hosts|apps)\.json|\.config/stripe/config\.toml|\.vercel/auth\.json|"
                         r"com\.vercel\.cli/auth\.json|\.fly/config\.yml|\.railway/config\.json|"
                         r"\.config/netlify/config\.json|\.wrangler/config/default\.toml|\.databrickscfg|"
                         r"\.cloudflared/cert\.pem|\.gradle/gradle\.properties|\.composer/auth\.json)")
# The user's own MCP settings, where a server's ``env`` and headers often hold its API key. A project's ``.cursor/mcp.json``
# is not one.
_MCP_SETTINGS = re.compile(r"^(?:~|/users/[^/]+|/home/[^/]+|/root)/(?:\.cursor/mcp\.json|\.copilot/mcp-config\.json|"
                           r"\.codeium/windsurf/mcp_config\.json|"
                           r"(?:library/application support|\.config)/claude/claude_desktop_config\.json)$")
# The directory of a credential store, or a glob over it (``~/.aws/*``, ``~/.aws/c*``): everything in it is read.
_SECRET_DIR = re.compile(r"(?:^|/)\.(?:aws|gnupg)(?:/[^/]*[*?\[][^/]*)?$")
_SOFT_DIR = re.compile(r"(?:^|/)\.(?:kube|docker|config/gh|config/gcloud)(?:/[^/]*[*?\[][^/]*)?$")
_ETC_SECRET = re.compile(r"^/(?:private/)?etc/(?:shadow|gshadow|master\.passwd|ssh/ssh_host_[\w_]+_key)$")
_SUDOERS = re.compile(r"^/(?:private/)?etc/sudoers(?:\.d/[\w.-]+)?$")   # a read shows rules, not secrets; a write is a deny
_PROC_SECRET = re.compile(r"^/proc/(?:self|\d{1,8})/(?:environ|mem|maps)$")
_BROWSER = re.compile(r"(?:chrome|chromium|firefox|mozilla|brave|safari|microsoft edge|vivaldi)")
_BROWSER_FILE = re.compile(r"(?:^|/)(?:login data|cookies|cookies\.sqlite|logins\.json|key[34]\.db|web data)$")
_KEYISH = re.compile(r"\.(?:p12|pfx|ppk|key|keystore|jks)$")
_PEMISH = re.compile(r"\.(?:pem|asc)$")
# A .pem or .asc that is a certificate, a CA bundle or a public key (the usual ones), unless the name says private or secret.
_PUBLIC_NAME = re.compile(r"(?:^|[-_.])(?:certs?|certificates?|chain|fullchain|ca|bundle|pub|public|sig|signature)(?:[-_.]|$)")
_APP_SECRET = re.compile(r"(?:^|/)(?:credentials\.json|client_secrets?[\w-]{0,20}\.json|service[-_]?account[\w-]{0,30}\.json|"
                         r"secrets\.(?:ya?ml|json|toml)|terraform\.tfstate|[\w-]{1,30}\.tfvars)$")


_SLASHES = re.compile(r"/(?:\.?/)+")
_TEST_DIRS = frozenset({"test", "tests", "testdata", "fixtures", "fixture", "__fixtures__", "spec", "specs", "__tests__"})


def _clean_path(path: str) -> str:
    """``path`` without NUL bytes (the shell ignores them) and with repeated slashes and ``/./`` collapsed, which is how the
    system reads them: ``~/.ssh//./id_rsa`` is ``~/.ssh/id_rsa``."""
    if "\x00" in path:
        path = path.replace("\x00", "")
    return _SLASHES.sub("/", path) if "/" in path else path


def _pathlike(word: str) -> bool:
    """A word that is probably a path rather than a pattern, a program text or a URL."""
    return word.startswith(("/", "~", "$", ".")) or ("/" in word and "://" not in word and not any(c.isspace() for c in word))


def _test_fixture(path: str, n: str) -> bool:
    """``n`` (the lower-cased, normalised ``path``) lies in a test directory and in no directory that starts with a dot. A
    relative path is the project's by being relative; an absolute one must lie inside the call's working directory, which must
    itself be neither the home directory nor the root (``~/tests/id_rsa`` is the user's own)."""
    folders = n.split("/")[:-1]
    if not _TEST_DIRS & set(folders) or any(f.startswith(".") and f not in (".", "..") for f in folders):
        return False
    if not path.startswith(("/", "~", "$")):
        return True
    try:
        cwd = _WORKDIR.get() or winpaths.posix(os.getcwd())
    except OSError:
        return False
    if _norm(cwd) in ("", "~", "/"):
        return False
    if path.startswith("/") and cwd.startswith("/"):   # as spelled: _norm would make /Users/a and /Users/b the same ~
        here, project = posixpath.normpath(path).lower(), posixpath.normpath(cwd).lower()
    else:
        here, project = n, _norm(cwd).lower()
    return here.startswith(project.rstrip("/") + "/")


# What a file in ~/.ssh is, by its name. A key is named like one (``id_ed25519``, ``work_rsa``, ``deploy.pem``) or holds the
# text that starts a private key; the names below are lists of hosts, options and public keys that hold no secret.
_SSH_KEYISH = re.compile(r"^(?:id_|identity)|[_.-](?:rsa|dsa|ecdsa|ed25519)(?:[_.-]|$)|\.(?:pem|key|ppk|p12|pfx)$|private|secret")
_SSH_PLAIN = re.compile(r"^(?:config|known_hosts|authorized_keys2?)(?:\.[\w.-]{1,40}|~)?$|^(?:allowed_signers|environment|rc)$")
_PRIVATE_KEY_TEXT = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File")
_SSH_OTHER = "a file in the SSH directory that is not a known public one, so it may be a private key"


def _from_workdir(path: str) -> str | None:
    """``path`` read from the working directory of the call, when it is relative and the directory is known (absolute)."""
    cwd = _WORKDIR.get()
    path = path.strip().strip("\"'")
    if not cwd.startswith("/") or not path or path.startswith(("/", "~", "$", "-")) or "://" in path:
        return None
    return posixpath.normpath(posixpath.join(cwd, path))


def _file_of(path: str) -> str | None:
    """The file a path names on this machine (``~`` and ``$HOME`` spelled out, a relative path from the working directory), or
    None when it is a glob, has a variable or is not a regular file."""
    path = path.strip().strip("\"'")
    if re.match(r"^\$\{?HOME\}?(?=/|$)", path):
        path = "~" + re.sub(r"^\$\{?HOME\}?", "", path)
    if "$" in path or any(c in path for c in "*?["):
        return None
    full = winpaths.posix(os.path.expanduser(path)) if path.startswith("~") else _from_workdir(path) or path
    there = winpaths.on_disk(full)
    return there if full.startswith("/") and os.path.isfile(there) else None


def _holds_private_key(path: str) -> bool:
    """The file exists and starts like a private key (a PEM or OpenSSH header, a PuTTY key file)."""
    full = _file_of(path)
    if full is None:
        return False
    try:
        with open(full, "rb") as handle:
            return bool(_PRIVATE_KEY_TEXT.search(handle.read(4096).decode("latin-1")))
    except OSError:
        return False


def _ssh_level(path: str, n: str, base: str, raw: str) -> tuple[str, str] | None:
    """The verdict on a path in ``~/.ssh``. A key by its name, or by the text it holds when the file is there to read, is a deny.
    A list of hosts, an options file or a public-key list is not secret. Any other name could be a key, and is asked about."""
    if base == ".ssh" or n.endswith(".ssh/*") or raw.endswith(".ssh/*"):
        return DENY, "the SSH directory"
    if _KEY_NAME.match(base) or _SSH_KEYISH.search(base):
        return DENY, "an SSH private key"
    if any(c in base for c in "*?[") and "/config.d/" not in "/" + n:
        return DENY, "the SSH directory"   # a glob over the directory reaches its keys
    if _SSH_PLAIN.match(base) or "/config.d/" in "/" + n or n.startswith("config.d/"):
        return (DENY, "an SSH private key") if _holds_private_key(path) else None
    return (DENY, "an SSH private key") if _holds_private_key(path) else (ASK, _SSH_OTHER)


_SYSTEM_SECRETS = ("/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/ssh/ssh_host_rsa_key",
                   "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_dsa_key",
                   "/proc/self/environ", "/proc/1/environ", "/proc/self/mem", "/proc/self/maps")
# Files of /etc that a glob over the directory also matches: a pattern that reaches many of them is a read of the directory.
_ETC_ORDINARY = ("/etc/hosts", "/etc/passwd", "/etc/group", "/etc/fstab", "/etc/hostname", "/etc/resolv.conf", "/etc/services",
                 "/etc/shells", "/etc/os-release", "/etc/profile", "/etc/bashrc", "/etc/issue", "/etc/motd", "/etc/environment",
                 "/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/etc/ssh/ssh_host_rsa_key.pub", "/etc/sudoers")


def _segments_match(name: str, pattern: str) -> bool:
    """``pattern`` (a path with globs) matches ``name`` segment by segment: a ``*`` does not reach across a ``/``."""
    names, patterns = name.split("/"), pattern.split("/")
    return len(names) == len(patterns) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(names, patterns, strict=True))


def _system_glob(pattern: str) -> tuple[str, str] | None:
    """The verdict on a glob over the system secrets (``/etc/shado?``, ``/etc/ssh/ssh_host_*_key``, ``/proc/*/environ``): the
    verdict of the secret it can only be. A glob that reaches many of the ordinary files of ``/etc`` as well (``/etc/*``,
    ``/etc/s*``) is asked about: it reads the directory."""
    g = posixpath.normpath("/" + pattern.lstrip("/")).lower().removeprefix("/private") if pattern.startswith("/") else ""
    if not g or not any(c in g for c in "*?["):
        return None
    if not any(_segments_match(secret, g) for secret in _SYSTEM_SECRETS):
        return None
    if sum(_segments_match(name, g) for name in _ETC_ORDINARY) >= 3:
        return ASK, "a glob over /etc that reaches system secret files (shadow, ssh host keys)"
    return DENY, "a system secret file"


# The directories of the credential stores above, as a path below a home or a project: a glob over one of them in the directory
# part of a path (``~/.s*h/id_*``, ``~/.[a]ws/cred*``) is read as the directory it can be.
_CRED_DIRS = (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".heroku", ".oci", ".cargo", ".password-store",
              ".terraform.d", ".codex", ".gemini", ".claude", ".copilot", ".mcp-auth", ".config/gh", ".config/gcloud",
              ".config/doctl", ".config/op", ".config/rclone", ".config/git", ".config/doppler", ".local/share/keyrings",
              "library/keychains")


def _hidden_match(name: str, pattern: str) -> bool:
    """``pattern`` matches the file name ``name`` as the shell matches it: a name that starts with a dot only by a pattern that
    starts with one (``*`` is not ``.ssh``)."""
    return (not name.startswith(".") or pattern.startswith(".")) and fnmatch.fnmatchcase(name, pattern)


def _cred_dir_level(path: str) -> tuple[str, str] | None:
    """The verdict on ``path`` when a glob in its directory part can be the directory of a credential store: the strongest of
    the verdicts on the paths with that directory in its place (``~/.s*h/id_*`` is read as ``~/.ssh/id_*``)."""
    head, _, base = path.strip().strip("\"'").rpartition("/")
    if not head or not any(c in head for c in "*?["):
        return None
    parts = head.split("/")
    best = None
    for directory in _CRED_DIRS:
        wanted = directory.split("/")
        k = len(wanted)
        if len(parts) < k or not all(_hidden_match(w, p.lower()) for w, p in zip(wanted, parts[-k:], strict=True)):
            continue
        hit = _cred_level_as_written("/".join([*parts[:-k], *wanted, base]))
        if hit and hit[0] == DENY and k > 1 and wanted[-1] in ("keyrings", "keychains") and base \
                and not any(_hidden_match(name, base.lower()) for name in _KEYRING_FILES):
            hit = ASK, "a glob over a directory that can be the keyring or keychain directory"
        if hit and (best is None or hit[0] == DENY and best[0] != DENY):
            best = hit
    return best


# Files a keyring or keychain directory holds: a glob over the directory part is a read of the keyring only when its last part
# can name one of them (``~/.local/share/*/login.keyring`` is, ``~/.local/share/*/x.json`` is a read of some application's data).
_KEYRING_FILES = ("login.keyring", "default.keyring", "user.keystore", "login.keychain-db", "login.keychain",
                  "metadata.keychain-db", "system.keychain")
# Files that hold a credential by their name alone, and in the directory of a credential store the files the rules above name:
# a glob in the last part of a path that matches one of them is read as that file (``~/.net?c`` is ``~/.netrc``).
_CRED_FILES = (".netrc", ".vault-token", ".git-credentials", ".npmrc", ".pypirc", ".pgpass", ".my.cnf", ".s3cfg", ".boto",
               ".claude.json", ".doppler.yaml", ".doppler.yml", "config", "config.json", "rclone.conf", "credentials",
               "credentials.toml", "credentials.db", "access_tokens.db", "application_default_credentials.json",
               "legacy_credentials", "hosts.yml", "hub", "auth.json", "oauth_creds.json", "mcp-oauth-tokens.json",
               "providers.json", ".credentials.json", "accesstokens.json", "msal_token_cache.json", "credentials.tfrc.json")
# Files and directories most homes, projects and application directories hold. A glob that matches two of them as well
# (``~/.n*``, ``~/.*rc``, ``*.json``) is a read of many ordinary files: a credential it can reach is asked about rather than
# refused, and one asked about by name is not.
_ORDINARY_NAMES = (".bashrc", ".bash_profile", ".bash_history", ".bash_logout", ".bash_sessions", ".zshrc", ".zshenv",
                  ".zprofile", ".zlogin", ".zsh_history", ".zsh_sessions", ".profile", ".inputrc", ".hushlogin", ".gitconfig",
                  ".gitignore", ".gitignore_global", ".gitattributes", ".gitmodules", ".git", ".github", ".vimrc", ".viminfo",
                  ".vim", ".tmux.conf", ".node_repl_history", ".npm", ".nvm", ".nvmrc", ".yarnrc", ".yarn", ".cache", ".config",
                  ".local", ".lesshst", ".python_history", ".python-version", ".wget-hsts", ".ds_store", ".trash",
                  ".cfusertextencoding", ".editorconfig", ".eslintrc", ".prettierrc", ".babelrc", ".pylintrc", ".coveragerc",
                  ".flake8", ".condarc", ".cargo", ".rustup", ".pyenv", ".venv", ".vscode", ".idea", ".cursor", ".docker",
                  ".kube", ".ssh", ".aws", ".gnupg", ".oh-my-zsh", ".bundle", ".gem", ".m2", ".gradle", ".android",
                  ".sqlite_history", ".psql_history", ".mysql_history", ".irb_history", ".tool-versions", ".dockerignore",
                  ".pre-commit-config.yaml", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".terraform", ".bun", ".deno",
                  "settings.json", "package.json", "tsconfig.json", "state.json", "settings.yaml", "history.db", "cache.db",
                  "readme.md", "notes.txt")


def _cred_file_glob(path: str) -> tuple[str, str] | None:
    """The verdict on ``path`` when a glob in its last part (not made of glob characters alone) can name a credential file:
    the strongest verdict of the files it matches, asked about when the glob also matches many ordinary files."""
    head, slash, base = path.strip().strip("\"'").rpartition("/")
    if len(path) > _PATH_CAP or not any(c in base for c in "*?[") or _glob_only(base):
        return None
    pattern = base.lower()
    best = None
    for name in _CRED_FILES:
        if _hidden_match(name, pattern) and (hit := _cred_level_named(head + slash + name)):
            if best is None or hit[0] == DENY and best[0] != DENY:
                best = hit
    if best and sum(_hidden_match(name, pattern) for name in _ORDINARY_NAMES) >= 2:
        return (ASK, f"a glob that can match {best[1]}") if best[0] == DENY else None
    return best


def _cred_level(path: str) -> tuple[str, str] | None:
    """(decision, what) when ``path`` names a credential store. A path over ``_PATH_CAP`` characters (after repeated slashes are
    collapsed) is not read: it is asked about, never passed as safe."""
    if not path:
        return None
    call = _CALL_PATHS.get()
    if call is None or len(path) > _PATH_CAP:
        return _level(path)
    if path not in call.levels:
        call.levels[path] = _level(path)
    return call.levels[path]


def _level(path: str) -> tuple[str, str] | None:
    found = _cred_level_as_written(path)
    if (found is None or found[0] != DENY) and len(path) <= _PATH_CAP and (globbed := _cred_dir_level(_clean_path(path))):
        return globbed if found is None or globbed[0] == DENY else found
    return found


def _cred_level_as_written(path: str) -> tuple[str, str] | None:
    found = _cred_level_named(path)
    if found is not None and found[0] == DENY or not path:
        return found
    globbed = _cred_file_glob(_clean_path(path))
    return globbed if found is None or globbed is not None and globbed[0] == DENY else found


def _cred_level_named(path: str) -> tuple[str, str] | None:
    if not path:
        return None
    path = _clean_path(path)
    if len(path) > _PATH_CAP:
        if not _pathlike(path):
            return None
        _note_cap(_PATH_CAP_WHY)
        return ASK, _PATH_CAP_WHY
    n = _norm(path).lower() if path.startswith(("~", "$", "/")) else posixpath.normpath(path.strip()).lower()
    raw = path.strip().lower()
    base = n.rpartition("/")[2]
    anchored = [n]   # the system files are named from the root, so a relative path is also read from the working directory
    if (resolved := _from_workdir(path)) is not None:
        anchored.append(_norm(resolved).lower())
    if any(_ETC_SECRET.match(a) or _PROC_SECRET.match(a) for a in anchored):
        return DENY, "a system secret file"
    if any(c in path for c in "*?[") and (globbed := _system_glob(path.strip().strip("\"'"))):
        return globbed
    if any(_SUDOERS.match(a) for a in anchored):
        return ASK, "the sudo rules"
    if base.endswith(".pub"):
        return None
    if _CLOUD_FILES.search(n):
        return DENY, "a cloud credential store or keychain"
    if _SECRET_DIR.search(n):
        return DENY, "files of a credential directory" if re.search(r"[*?\[]", n) else "a directory of credentials"
    if _SOFT_DIR.search(n):
        return ASK, "a directory of credential files"
    if "/.ssh/" in "/" + n + "/" or n.endswith("/.ssh") or n == ".ssh" or n.startswith(".ssh/"):
        return _ssh_level(path, n, base, raw)
    if _KEY_NAME.match(base):
        if _test_fixture(path, n):   # tests/fixtures/id_rsa, relative or absolute: a sample key
            return ASK, "a file named like an SSH private key, in a test directory"
        return DENY, "an SSH private key"
    if base in (".netrc", "_netrc"):
        return DENY, "a file of host logins and passwords"
    if _SOFT_FILES.search(n):
        return ASK, "a credential file"
    if _MCP_SETTINGS.match(n):
        return ASK, "MCP settings, which often hold API keys"
    if _ENV_FILE.match(base) and not _ENV_SAMPLE.search(base):
        return ASK, "an environment file"
    if _BROWSER_FILE.search(n) and _BROWSER.search(n):
        return ASK, "a browser credential store"
    if _KEYISH.search(base) or _APP_SECRET.search(n):
        return ASK, "a key or secret file"
    if _PEMISH.search(base):
        private = bool(re.search(r"priv|secret", base))
        if private or (base.endswith(".pem") and not _PUBLIC_NAME.search(base)):
            return ASK, "a key or secret file"
    return None


def overwrite_level(path: str) -> tuple[str, str] | None:
    """(ASK, what) when writing, appending to or emptying ``path`` would replace a key or a cloud credential (or a file of
    ``~/.ssh`` that may be one): a write is never a deny, since the user may be installing the file."""
    cred = _cred_level(path) if path.strip() else None
    if cred and (cred[0] == DENY or cred[1] == _SSH_OTHER):
        return ASK, cred[1]
    return None


# Programs that read a file argument and show or pass on what is in it.
_READERS = frozenset({"cat", "bat", "batcat", "less", "more", "most", "head", "tail", "tac", "nl", "od", "xxd", "hexdump", "hd",
                      "strings", "base64", "openssl", "cp", "rsync", "scp", "tar", "zip", "7z", "7za", "gzip", "bzip2", "xz",
                      "zstd", "cut", "sort", "uniq", "tee", "paste", "rev", "fold", "grep", "egrep", "fgrep", "rg", "ag", "ack",
                      "awk", "gawk", "sed", "open", "vim", "vi", "nano", "emacs", "code", "view", "pbcopy", "xclip", "diff",
                      "cmp", "jq", "yq", "sqlite3", "split", "dd", "dcfldd", "dc3dd", "curl", "wget", "ditto", "cpio", "pax",
                      "ln", "install", "mail", "mailx", "sendmail", "ftp", "sftp", "nc", "ncat", "netcat", "socat", "base32",
                      "uuencode",
                      "gpg", "age", "find", "xargs", "type", "echo-file", "source", ".",
                      # programs that print or pass on the text they are given, as ``cat`` does
                      "tr", "fmt", "column", "expand", "unexpand", "comm", "join", "pr", "iconv", "shuf", "col", "rs",
                      }) | _EDITORS
_PATTERN_FIRST = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "sed"})
_CRED_TEXT = re.compile(r"\.ssh/(?:id_|\w{1,20}_rsa)|\.aws/credentials|\.netrc|/etc/shadow|\.vault-token|library/keychains|"
                        r"\.gnupg/private-keys|\.config/gcloud/(?:credentials|application_default)", re.I)
_CLI_SECRETS = (
    (("security", "find-generic-password"), DENY), (("security", "find-internet-password"), DENY),
    (("security", "dump-keychain"), DENY), (("security", "export"), DENY),
    (("gpg", "--export-secret-keys"), DENY), (("gpg2", "--export-secret-keys"), DENY),
    (("git", "credential", "fill"), DENY), (("git", "credential-osxkeychain", "get"), DENY),
    (("gcloud", "auth", "print-access-token"), ASK), (("gcloud", "auth", "print-identity-token"), ASK),
    (("gcloud", "auth", "application-default", "print-access-token"), ASK),
    (("aws", "configure", "get"), ASK), (("aws", "configure", "export-credentials"), ASK),
    (("aws", "sts", "get-session-token"), ASK), (("aws", "sts", "assume-role"), ASK),
    (("az", "account", "get-access-token"), ASK), (("gh", "auth", "token"), ASK), (("gh", "auth", "status", "-t"), ASK),
    (("gh", "auth", "status", "--show-token"), ASK), (("kubectl", "config", "view", "--raw"), ASK),
    (("kubectl", "get", "secret"), ASK), (("kubectl", "get", "secrets"), ASK), (("heroku", "auth:token"), ASK),
    (("fly", "auth", "token"), ASK), (("npm", "token", "list"), ASK), (("vault", "read"), ASK), (("vault", "kv", "get"), ASK),
    (("op", "read"), ASK), (("op", "item", "get"), ASK), (("doppler", "secrets"), ASK), (("pass", "show"), ASK),
    (("lpass", "show"), ASK), (("terraform", "show"), ASK), (("docker", "config"), ASK), (("pulumi", "config", "get"), ASK),
)


# Long options of the programs in ``_CLI_SECRETS`` that the program accepts cut short, with the shortest cut it takes for that one
# option alone (gpg: ``--export-secret-k``, since ``--export`` and ``--export-secret-subkeys`` are options of their own).
_CUT_OPTIONS = {"--export-secret-keys": 17}


def _in_order(argv: list[str], needle: tuple[str, ...]) -> bool:
    it = iter(argv)
    return all(any(token == want or (shortest := _CUT_OPTIONS.get(want)) is not None and len(token) >= shortest
                   and want.startswith(token) for token in it) for want in needle)


def _candidates(arg: str) -> list[str]:
    """The paths one argument may carry: itself, the part after ``=`` (``if=file``) and after ``@`` (``-F f=@file``)."""
    out = [arg]
    for sep in ("=", "@"):
        if sep in arg:
            out.append(arg.rpartition(sep)[2])
    return out


_SEARCHER_NAMES = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "ugrep", "ug"})
_NAME_PATTERN_LONG = frozenset({"exclude", "exclude-dir", "include", "include-dir", "glob", "iglob", "ignore", "ignore-dir"})


def _without_name_patterns(name: str, args: list[str]) -> list[str]:
    """The arguments of a searcher without the values of the options that give a pattern for names (``--exclude-dir=.ssh``,
    ``--include=*.py``, ``-g '!.ssh'``): they say which names to skip or keep, and are not a path that is read."""
    if name not in _SEARCHER_NAMES:
        return args
    out, i = list[str](), 0
    while i < len(args):
        a = args[i]
        if a.startswith("--") and len(a) > 2 and (head := a[2:].partition("="))[0] in _NAME_PATTERN_LONG:
            i += 1 if head[1] else 2
        elif name in ("rg", "ag") and a.startswith("-g") and not a.startswith("--"):   # -g GLOB, -gGLOB, -g=GLOB
            i += 2 if a == "-g" else 1
        else:
            out.append(a)
            i += 1
    return out


def _cred_args(argv: list[str]) -> tuple[str, str, str] | None:
    """(decision, what, path) for the first credential path among the arguments of a reading program."""
    name = _bin(argv[0])
    args = _without_name_patterns(name, argv[1:])
    if name in ("cp", "mv", "ln", "install", "rsync", "scp", "ditto"):  # the last path is where it goes, not what it reads
        positional = [i for i, a in enumerate(args) if not a.startswith("-")]
        if len(positional) > 1:
            args = args[:positional[-1]] + args[positional[-1] + 1:]
    if name in _PATTERN_FIRST and not any(a in ("-e", "-f", "--regexp", "--file") or a.startswith(("-e", "--regexp="))
                                          for a in args):
        skipped = False
        trimmed = []
        for a in args:
            if not skipped and not a.startswith("-"):
                skipped = True
                continue
            trimmed.append(a)
        args = trimmed
    if name == "openssl":  # -out and -keyout name files it writes
        args = [a for k, a in enumerate(args) if not (k and args[k - 1] in ("-out", "-keyout", "-outform", "-passout", "-new",
                                                                            "-newkey"))]
    best = None
    for a in args:
        if a.startswith("-") and "=" not in a and "@" not in a:
            continue
        for c in _candidates(a):
            hit = _cred_level(c)
            if hit and (best is None or hit[0] == DENY and best[0] != DENY):
                best = (hit[0], hit[1], c)
    return best


# Programs that name a file without reading or sending what is in it: a listing, a mode, a count, a signing login, a message.
_NAMES_ONLY = frozenset({"ls", "ll", "stat", "file", "test", "[", "[[", "wc", "du", "df", "realpath", "readlink", "dirname",
                         "basename", "ssh", "ssh-keygen", "ssh-add", "ssh-keyscan", "ssh-copy-id", "chmod", "chown", "chgrp",
                         "touch", "mkdir", "cd", "pushd", "popd", "echo", "printf", "which", "command", "type", "rm", "unlink",
                         "rmdir", "mv", "shred", "truncate", "find", "grep", "egrep", "fgrep", "rg", "ag", "ack", "open"})
_IDENTITY_OPTIONS = frozenset({"-i", "-I", "--identity-file"})


def _named_secret(argv: list[str]) -> tuple[str, str, str] | None:
    """(decision, what, path) for a key, cloud credential or system secret that any program but a listing or a login names
    among its arguments: not read by a rule of its own (``git add ~/.ssh/id_rsa``, ``gh gist create``, ``zip``, ``curl
    file://...``, ``rsync`` to a local directory), so asked about. A path that is only the identity a login signs with
    (``-i``, ``-o IdentityFile=``) is not named for reading."""
    name = _bin(argv[0])
    if name in _NAMES_ONLY:
        return None
    args = without_selectors(argv)[1:]
    if name == "az" and [_bin(a) for a in args[:2]] in (["identity", "list"], ["identity", "show"], ["identity", "create"]):
        args = args[2:]   # the identities of Azure: the name of a command, not of a key file
    for k, a in enumerate(args):
        if (k and args[k - 1] in _IDENTITY_OPTIONS) or a in _IDENTITY_OPTIONS or a.lower().startswith("identityfile"):
            continue
        if " " in a:   # a string a shell runs (``bash -c 'ssh -o IdentityFile=KEY host'``): the login keys in it are not named
            a = without_logins(a)
        for c in [*_candidates(a), a[7:] if a.lower().startswith("file://") else a]:
            c = c.strip("\"'")
            hit = _cred_level(c) if _pathlike(c) and "://" not in c else None
            if hit and (hit[0] == DENY or hit[1] == _SSH_OTHER):
                return ASK, hit[1], c
    return None


_CRON = re.compile(r"(?:^|/)(?:etc/(?:cron[\w.]*|anacrontab)|var/(?:spool/cron|at/tabs)|crontab)(?:/|$)")
_PERSIST = re.compile(
    r"(?:^|/)(?:\.(?:bash|zsh|ksh|csh|tcsh)rc|\.bash_(?:profile|login|logout|aliases)|\.profile|\.zprofile|\.zshenv|\.zlogin|"
    r"\.zlogout|\.zsh_?aliases|\.config/fish/(?:config\.fish|conf\.d/)|\.oh-my-zsh/custom/|\.envrc|etc/(?:profile|bashrc|zs"
    r"hrc|zshenv|"
    r"environment|bash\.bashrc|rc\.local|zsh/|profile\.d/|init\.d/|ld\.so\.(?:preload|conf)|launchd\.conf)|"
    r"library/launch(?:agents|daemons)/|etc/systemd/|lib/systemd/|\.config/systemd/|\.config/autostart/|"
    r"\.git/(?:hooks/|config$)|\.githooks/|\.husky/|\.git/modules/[\w./-]{0,200}hooks/|"
    r"\.github/(?:workflows|actions)/|\.github/dependabot\.ya?ml|\.gitlab-ci\.ya?ml|\.gitlab/|\.circleci/|jenkinsfile|"
    r"azure-pipelines\.ya?ml|\.travis\.ya?ml|bitbucket-pipelines\.ya?ml|\.buildkite/|\.drone\.ya?ml|cloudbuild\.ya?ml|"
    r"\.woodpecker/|\.ssh/(?:authorized_keys2?|config|rc|environment)|"
    r"(?:documents/(?:windows)?powershell|\.config/powershell)/(?:[\w.]{1,60}_)?profile\.ps1$|start menu/programs/startup/)"
    r"(?!\.(?:bak|orig|old|backup|save|swp|tmp|dist|sample|example)(?:$|[.\d])|~$)", re.I)   # a copy that nothing runs
_PERSIST_DENY = (re.compile(r"(?:^|/)(?:\.ssh/authorized_keys2?|etc/sudoers(?:\.d/[\w.-]+)?|etc/(?:passwd|shadow)|e"
                            r"tc/ld\.so\.preload)$", re.I))
_MALICIOUS_CONTENT = re.compile(
    r"\b(?:curl|wget)\b[^|;\n]{0,300}\|\s{0,3}(?:sudo\s{1,3})?(?:ba|z|da)?sh\b|/dev/(?:tcp|udp)/|\bnc(?:at)?\s[^\n;|&]{0,60"
    r"}-[a-z]{0,4}e\s|"
    r"\bbase64\s{1,3}(?:-d|--decode|-D)\b[^|;\n]{0,100}\|\s{0,3}(?:ba|z)?sh\b|\bmkfifo\b[^\n]{0,80}\bnc\b|"
    r"\bssh-(?:rsa|ed25519)\s{1,3}AAAA[\w+/]{20,}", re.I)


def persistence_path(path: str) -> tuple[str, str] | None:
    """(decision, why) when writing ``path`` sets up code that runs later or changes who can log in."""
    path = _clean_path(path)
    if len(path) > _PATH_CAP:
        if not _pathlike(path):
            return None
        _note_cap(_PATH_CAP_WHY)
        return ASK, _PATH_CAP_WHY
    n = _norm(path).lower() if path.startswith(("~", "$", "/")) else posixpath.normpath(path.strip().replace("\\", "/")).lower()
    if not n:
        return None
    if _PERSIST_DENY.search(n):
        return DENY, "an access file (authorized_keys, sudoers, passwd)"
    if _PERSIST.search(n) or _CRON.search(n):
        return ASK, "a file that runs code later (shell startup, cron, launchd, systemd, a git hook or a CI workflow)"
    return None
