"""Windows paths, in the one form that the rules read.

The rules are written for POSIX paths. On Windows a path comes as ``C:\\Users\\me\\.ssh``, as ``C:/Users/me/.ssh`` or, from Git
Bash, as ``/c/Users/me/.ssh``: the last form has no backslash and no colon, so it is the one all of them are brought to where a
path enters (``posix``, and ``in_text`` for a command). Where the disk is asked, ``on_disk`` turns it back.

On macOS and Linux every function here returns what it was given (``real`` is ``os.path.realpath``): there ``C:\\x`` is an
ordinary file name."""
from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path

WINDOWS = os.name == "nt"

_DRIVE = re.compile(r"(?:[\\/]{2}[?.][\\/])?([A-Za-z]):(?=[\\/]|$)")
_SHARE = re.compile(r"[\\/]{2}(?:[?.][\\/]UNC[\\/])?(?=[^\\/?.])", re.I)
_MOUNTED = re.compile(r"/([A-Za-z])(?=/|$)")   # as Git Bash writes a drive
_ADMIN = re.compile(r"//[^/]+/([A-Za-z])\$(?=/|$)")   # the share under which a machine offers a whole drive
_VARIABLE = r"\$\{?(?:HOMEDRIVE\}?\$\{?HOMEPATH|USERPROFILE|HOME|(?:LOCAL)?APPDATA)\}?(?=[\\/]|$)"
_HEAD = re.compile(r"~(?=\\)|" + _VARIABLE)
_AT_HOME = (("HOMEPATH", "~"), ("LOCALAPPDATA", "~/AppData/Local"), ("APPDATA", "~/AppData/Roaming"))
_TAIL = re.compile(r"(?<=[^/. ])[. ]+(?=/|$)")   # Windows drops the dots and blanks that end a name
_STREAM = re.compile(r":[^/]*")   # ``.env::$DATA`` is the text of ``.env``
# A path with a drive letter in a command: in quotes up to the quote that ends it, else up to a blank or a sign of the shell. The
# letter is not the end of a word (``http://``, ``host:/srv``).
_IN_TEXT = re.compile(r"(?<![\w/\\:.$-])(?:(?<=\")[A-Za-z]:[\\/][^\"\n]{0,4096}|(?<=')[A-Za-z]:[\\/][^'\n]{0,4096}|"
                      r"[A-Za-z]:[\\/][^\s\"'|;&<>()`]{0,4096})|"
                      r"(?<=[\"'])\\\\[^\"'\n]{1,4096}|" + _VARIABLE + r"[^\"\s|;&<>()`]{0,4096}")
# What Windows keeps where, as the rules know it: a drive is a root, and these are its system directories.
_SYSTEM = re.compile(r"/[a-z]/(?:windows(?:/system32|/syswow64)?|program files(?: \(x86\))?|progra~[12]|"
                     r"programdata)(?=/|$)", re.I)
_PEOPLE = re.compile(r"/[a-z](?=/users(?:/|$))", re.I)


def posix(path: str) -> str:
    """``C:\\Users\\me`` and ``C:/Users/me`` as ``/c/Users/me``, and a path on a share, or behind a variable that names a place of
    the user, with ``/`` for each ``\\``. Any other text is returned as it is: in a shell a ``\\`` may be more than a part of a
    path."""
    if not WINDOWS or not path:
        return path
    drive = _DRIVE.match(path)
    if drive:
        return f"/{drive[1].lower()}{path[drive.end():]}".replace("\\", "/")
    if share := _SHARE.match(path):
        there = "//" + path[share.end():].replace("\\", "/")
        admin = _ADMIN.match(there)
        return f"/{admin[1].lower()}{there[admin.end():]}" if admin else there
    if head := _HEAD.match(path):
        place = next((to for name, to in _AT_HOME if name in head[0]), head[0])
        return place + path[head.end():].replace("\\", "/")
    return path


def of_file(path: str) -> str:
    """What a file tool was given: as ``posix``, and a relative path with ``/`` for each ``\\``."""
    return trimmed(posix(path).replace("\\", "/")) if WINDOWS else path


def trimmed(path: str) -> str:
    """``path`` without the dots and blanks at the end of a name: Windows opens ``.ssh.\\id_rsa.`` as ``.ssh\\id_rsa``."""
    return _TAIL.sub("", path) if WINDOWS else path


def opened(path: str) -> str:
    """The file that a file tool opens for ``path``: as ``of_file``, without the stream that it may name, and with ``C:x``, which
    is read from the folder the drive is in, as ``x``."""
    if not WINDOWS:
        return path
    there = posix(path).replace("\\", "/")
    return trimmed(_STREAM.sub("", there[2:] if re.match(r"[A-Za-z]:", there) else there))


def in_text(command: str) -> str:
    """``command`` with each path that begins with a drive letter, a share or a place of the user as ``posix`` writes it."""
    return _IN_TEXT.sub(lambda m: posix(m[0]), command) if WINDOWS else command


def on_disk(path: str) -> str:
    """``path`` as Python opens it: ``/c/Users/me`` is ``C:/Users/me`` on Windows."""
    drive = _MOUNTED.match(path) if WINDOWS else None
    return f"{drive[1].upper()}:{path[drive.end():] or '/'}" if drive else path


def real(path: str) -> str:
    """The real path, as ``os.path.realpath`` finds it. On Windows a path without a drive (``/tmp/x``, which Git Bash keeps in a
    place of its own) names nothing that can be looked up, so it stays as it is written."""
    if not WINDOWS:
        return os.path.realpath(path)
    there = on_disk(path)
    if there == path and not _DRIVE.match(path):
        return posixpath.normpath(path) if path.startswith("/") else posix(os.path.realpath(path))
    return posix(os.path.realpath(there))


def without(text: str, path: str) -> str:
    """``text`` with ``path`` (as ``on_disk`` writes it) taken out, by either of its spellings."""
    return text.replace(path, " ").replace(path.replace("/", "\\"), " ") if WINDOWS else text.replace(path, " ")


def home() -> str:
    """The home directory of the user, as the rules read a path."""
    return posix(str(Path.home()))


def known(path: str) -> str:
    """An absolute path in ``posix`` form under the name that the rules know its place by: a drive is ``/``, its system
    directories are ``/etc``, and ``/c/Users`` is ``/Users``."""
    if not WINDOWS:
        return path
    if _MOUNTED.fullmatch(path.rstrip("/")):
        return "/"
    if (system := _SYSTEM.match(path)):
        return "/etc" + path[system.end():]
    people = _PEOPLE.match(path)
    return path[people.end():] if people else path
