"""The config entry itself: how a server is reached and what is started."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from intentshield import credentials
from intentshield.install import remote, server_stem
from intentshield.shell.lexical import _SHELLS as SHELLS

from .model import _BRIDGES, _LOOPBACK, Finding, Server, _clip
from .roles import _entry

# What a server may inherit from the scanning shell, as the MCP SDK's own default list: enough to find its
# interpreter and temp directory, none of the API keys in the environment.
_SAFE_ENV = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP",
             "SystemRoot", "SYSTEMROOT", "SYSTEMDRIVE", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "USERNAME",
             "HOMEDRIVE", "HOMEPATH", "PROCESSOR_ARCHITECTURE", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")


def safe_environment() -> dict[str, str]:
    return {key: os.environ[key] for key in _SAFE_ENV if key in os.environ}


def upstream_config(server: Server) -> dict[str, Any] | None:
    """The proxy's upstream config to start ``server`` as its client would, or None for a transport the
    proxy cannot speak (SSE). A server ``wrap`` put behind the proxy is started directly."""
    entry = server.entry
    command, args = entry.get("command"), [str(a) for a in entry.get("args") or []]
    if command and Path(str(command)).stem == "intentshield-mcp" and "--config" in args:
        try:
            upstream = json.loads(Path(args[args.index("--config") + 1]).read_text(encoding="utf-8"))["upstreams"][0]
            if own := remote.client_entry(entry, upstream):   # wrapped with --http
                entry, command, args = own, "", []
            else:
                command, args = upstream["command"], upstream.get("args", [])
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            return None
    config: dict[str, Any] = {"server_id": server_stem(server.name), "timeout_seconds": 20, "read_timeout_seconds": 20}
    if command:
        env = {str(k): str(v) for k, v in (entry.get("env") or {}).items()}
        return {**config, "transport": "stdio", "command": str(command), "args": args, "env": {**safe_environment(), **env}}
    url = entry.get("url") or entry.get("httpUrl") or entry.get("serverUrl")
    if url and entry.get("type") != "sse" and not str(url).rstrip("/").endswith("/sse"):
        return {**config, "transport": "streamable_http", "url": str(url),
                "headers": {str(k): str(v) for k, v in (entry.get("headers") or {}).items()}}
    return None


# --- the config entry itself: how a server is reached and what is started -------------------------------------------------
_DOWNLOAD_TO_SHELL = re.compile(
    # curl ... | sh, also through sudo or env
    r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\w+=\S*\s+)*)?(?:\S*/)?(?:ba|z|da|k|a)?sh\b"
    r"|\b(?:sh|bash|zsh|source)\s+<\(\s*(?:curl|wget)\b"                       # bash <(curl ...)
    r"|\b(?:sh|bash|zsh|dash|ksh)\s+-\w*c\s+[\"']?\$\(\s*(?:curl|wget)\b"     # sh -c "$(curl ...)"
    r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b",                                # eval "$(curl ...)"
    re.I)
# What a launcher takes as its package: the value of these options, or else the first word that is not an option. ``VALUES``
# are the options that take the next word as their value (so that it is not read as the package).
_NPM_LAUNCHERS = frozenset({"npx", "bunx", "pnpx"})
_PY_LAUNCHERS = frozenset({"uvx", "pipx"})
_SPEC_OPTIONS = {"npx": {"-p", "--package"}, "bunx": {"-p", "--package"}, "pnpx": {"-p", "--package"},
                 "uvx": {"--from"}, "pipx": {"--spec"}}
_VALUE_OPTIONS = {
    "npx": {"-c", "--call", "--registry", "--cache", "--prefix", "--userconfig", "--node-options", "-w", "--workspace"},
    "bunx": {"--registry", "--cache-dir", "--config", "-c", "--cwd"},
    "pnpx": {"--registry", "--cache", "--prefix", "--userconfig"},
    "uvx": {"--with", "--with-editable", "--with-requirements", "--python", "-p", "--index", "--index-url", "-i",
            "--extra-index-url", "--default-index", "--constraints", "-c", "--overrides", "--env-file", "--directory",
            "--project", "--config-file", "--cache-dir", "--index-strategy", "--resolution", "--prerelease",
            "--exclude-newer", "--keyring-provider", "-w", "--refresh-package", "--reinstall-package"},
    "pipx": {"--python", "--pip-args", "--index-url", "--verbose"},
}
_CONTAINER_RUNNERS = frozenset({"docker", "podman", "nerdctl"})
_RUN_VALUE_OPTIONS = frozenset({
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user", "--network", "--net",
    "--env-file", "--mount", "-l", "--label", "--entrypoint", "--platform", "--add-host", "--cap-add", "--cap-drop", "--device",
    "--hostname", "-h", "--memory", "-m", "--cpus", "--pull", "--restart", "--security-opt", "--tmpfs", "--ulimit",
    "--shm-size", "--log-driver", "--dns", "--group-add", "--pid", "--ipc", "--runtime", "--gpus", "-a", "--attach"})
_FLOATING_TAGS = frozenset({"latest", "stable", "main", "master", "edge", "nightly", "dev", "develop", "next", "canary"})
_GIT_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"})
_GIT_START = ("git+", "git://", "git@", "github:", "gitlab:", "bitbucket:", "ssh://")
_COMMIT = re.compile(r"[0-9a-f]{7,40}")
_TAG = re.compile(r"v?\d+(?:\.\d+)*[\w.+-]*")
_EXACT_VERSION = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")
_NPM_SHORTHAND = re.compile(r"[\w.-]+/[\w.-]+(?:#.*)?")


def _stem(command: str) -> str:
    """``npx`` for ``/usr/bin/npx``, ``C:\\nodejs\\npx.cmd`` and ``npx.exe``."""
    name = re.split(r"[\\/]", command[-300:])[-1].lower()
    stem, dot, extension = name.rpartition(".")
    return stem if dot and extension in {"cmd", "exe", "bat"} else name


def _small_file(path: Path) -> bool:
    try:
        return path.is_file() and path.stat().st_size <= 1 << 20   # not a pipe or a device a config can name
    except OSError:
        return False


def _launch(server: Server) -> tuple[str, list[str]]:
    """The program and arguments the config entry starts: for a server ``wrap`` put behind the proxy, the real one; for
    ``cmd /c npx ...``, ``npx ...``."""
    entry = _entry(server)
    command, args = entry.get("command"), entry.get("args")
    command = command if isinstance(command, str) else ""
    args = [a for a in args[:200] if isinstance(a, str)] if isinstance(args, list) else []
    if _stem(command) == "intentshield-mcp" and "--config" in args[:-1] and _small_file(Path(args[args.index("--config") + 1])):
        try:
            config = upstream_config(server)
        except (TypeError, ValueError, AttributeError):
            config = None
        if config and config.get("transport") == "stdio":
            return config["command"], list(config["args"])
    if _stem(command) == "cmd" and len(args) > 1 and args[0].lower() in {"/c", "/k"}:
        return args[1], args[2:]
    return command, args


def _shown(spec: str) -> str:
    """A package or source for a message: no password, token or query in a URL, and not long."""
    if "://" in spec:
        try:
            parts = urlsplit(spec.removeprefix("git+"))
            spec = f"{parts.scheme}://{parts.hostname or ''}{parts.path}"
        except ValueError:
            spec = spec.partition("://")[0] + "://..."
    return _clip(credentials.mask(spec), 80)


def _plain_http_host(server: Server, command: str, args: list[str]) -> str | None:
    """The host of a server on another machine that the entry reaches with ``http://``: in its URL, or given to a program that
    stands in for it (``npx mcp-remote http://...``)."""
    entry = _entry(server)
    urls = [entry.get(key) for key in ("url", "httpUrl", "serverUrl")]
    words = [command, *args[:12]]
    if any(_stem(w[-80:]).partition("@")[0] in _BRIDGES for w in words):
        urls += words
    for url in urls:
        if not isinstance(url, str) or not url[:8].lower().startswith("http://"):
            continue
        try:
            host = urlsplit(url[:2048]).hostname or ""
        except ValueError:
            continue
        if host and not _LOOPBACK.fullmatch(host) and "$" not in host and "{" not in host:   # a placeholder is not a host
            return host
    return None


def _pipes_download_to_shell(command: str, args: list[str]) -> str | None:
    if _stem(command) not in SHELLS and " " not in command.strip():
        return None
    found = _DOWNLOAD_TO_SHELL.search(" ".join([command, *args]))
    if not found:
        return None
    # only the program, the address (scheme://host/path) and the shell: a header, an option, a quoted word or a query of the
    # command line may hold a secret, so none of them is printed
    text = found.group(0)
    program = re.search(r"\b(?:curl|wget)\b", text)
    url = _URL_IN_TEXT.search(" ".join([command, *args]), found.start())
    shell_word = re.findall(r"\b(?:ba|z|da|k|a)?sh\b|\bsource\b", text)
    return _clip(" ".join(filter(None, (program[0] if program else "a download", _shown(url[0]) if url else "",
                                        "into " + (shell_word[-1] if shell_word else "a shell")))), 80)


_URL_IN_TEXT = re.compile(r"(?:git\+)?[A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s'\"|;&<>()`]+")


def _launch_specs(launcher: str, args: list[str]) -> list[str]:
    """What ``npx``, ``bunx``, ``uvx`` or ``pipx run`` is asked to run: the value of ``-p`` or ``--from``, else the first word
    that is not an option (or the value of one that takes a value)."""
    if launcher == "pipx":
        if "run" not in args:
            return []
        args = args[args.index("run") + 1:]
    named, valued = _SPEC_OPTIONS[launcher], _VALUE_OPTIONS[launcher]
    given: list[str] = []
    at = 0
    while at < len(args):
        arg = args[at]
        if arg.startswith("-") and len(arg) > 1 and arg != "--":
            option, equals, value = arg.partition("=")
            if option in named:
                if equals:
                    given.append(value)
                elif at + 1 < len(args):
                    given.append(args[at + 1])
                    at += 1
            elif option in valued and not equals:
                at += 1
        elif arg != "--":
            return given or [arg]
        at += 1
    return given


def _image(args: list[str]) -> str | None:
    """The image of ``docker run [options] IMAGE``."""
    if "run" not in args:
        return None
    rest = args[args.index("run") + 1:]
    at = 0
    while at < len(rest):
        arg = rest[at]
        if arg.startswith("-") and len(arg) > 1:
            at += 1 if "=" in arg or arg not in _RUN_VALUE_OPTIONS else 2
        else:
            return arg
    return None


def _ref_pinned(ref: str) -> bool:
    return bool(_COMMIT.fullmatch(ref) or _TAG.fullmatch(ref))


def _unpinned_spec(launcher: str, spec: str) -> tuple[str, str] | None:
    """(rule, what is missing) when ``spec`` can change under the user's feet, else None. A local path, and a value that holds a
    placeholder, are not read."""
    if not spec or len(spec) > 500 or "$" in spec or "{" in spec:
        return None
    if spec.startswith(("/", "./", "../", "~", ".\\", "file:")) or re.match(r"[A-Za-z]:[\\/]", spec):
        return None
    lower = spec.lower()
    fragment = spec.partition("#")[2].split("&")[0] if "#" in spec else ""
    body = spec.partition("#")[0]
    source = lower.startswith(_GIT_START)
    web = lower.startswith(("http://", "https://"))
    if web:
        try:
            parts = urlsplit(body)
        except ValueError:
            return None
        source = source or (parts.hostname or "") in _GIT_HOSTS or parts.path.endswith(".git")
        if not source:   # an archive: a version in its name or a hash after it fixes it
            fixed = re.search(r"\d+\.\d+\.\d+", parts.path) or "sha" in fragment.lower()
            return None if fixed else ("unpinned_source", "the address names no version and no hash")
    if not source and launcher in _NPM_LAUNCHERS and _NPM_SHORTHAND.fullmatch(spec) and not spec.startswith("@"):
        source = True   # npx owner/repo is a GitHub repository
    if source:
        ref = ""
        if "://" in body:
            try:
                path = urlsplit(body.removeprefix("git+")).path
            except ValueError:
                return None
            ref = path.rpartition("@")[2] if "@" in path else ""
        if not ref and fragment and "=" not in fragment:   # pip's #egg=name is not a ref
            ref = fragment
        if ref and _ref_pinned(ref):
            return None
        return "unpinned_source", ("no commit or tag is given" if not ref
                                   else f"the ref {_clip(ref, 30)} is a branch or a range, not a commit or tag")
    if launcher in _NPM_LAUNCHERS:
        version = (spec[1:] if spec.startswith("@") else spec).partition("@")[2]
        if _EXACT_VERSION.fullmatch(version):
            return None
        return "unpinned_package", ("no version is given" if not version
                                    else f"@{_clip(version, 30)} is a tag or a range, not one version")
    if re.search(r"[<>=!~]", spec):   # name==1.2.3 is exact; name==1.*, name>=1 and a range are not
        if re.search(r"==\s*\d[\w.+!-]*$", spec):
            return None
        return "unpinned_package", "no exact version is given (write name==1.2.3)"
    version = spec.partition("@")[2]   # uvx also takes name@1.2.3
    if _EXACT_VERSION.fullmatch(version):
        return None
    return "unpinned_package", "no version is given" if not version else f"@{_clip(version, 30)} is a tag, not one version"


def _entry_findings(server: Server) -> list[Finding]:
    """What the config entry says about how the server is reached and what is started. Read without starting anything."""
    command, args = _launch(server)
    out: list[Finding] = []

    def add(rule: str, message: str) -> None:
        out.append(Finding(rule, server.path, server.name, message))

    if host := _plain_http_host(server, command, args):
        add("plain_http_remote", f"{host} is reached over http, not https: anyone on the way can read or change the calls "
                                 "and the answers")
    if piped := _pipes_download_to_shell(command, args):
        add("pipe_to_shell", f"the entry downloads a script and runs it in a shell ({piped}): whatever the address serves "
                             "when the client starts runs with your rights")
    launcher = _stem(command)
    if launcher in _NPM_LAUNCHERS | _PY_LAUNCHERS:
        for spec in _launch_specs(launcher, args)[:3]:
            if found := _unpinned_spec(launcher, spec):
                rule, why = found
                add(rule, f"{launcher} runs {_shown(spec)}: {why}; an update changes what runs")
                break
    elif launcher in _CONTAINER_RUNNERS and (image := _image(args)) and "$" not in image and "{" not in image:
        tag = "" if "@sha256:" in image else image.rpartition("/")[2].partition(":")[2]
        if "@sha256:" not in image and tag in _FLOATING_TAGS | {""}:
            add("unpinned_package", f"{launcher} runs the image {_shown(image)}: "
                                    f"{'no tag is given' if not tag else 'the tag ' + tag + ' moves'}; a new image changes "
                                    "what runs")
    return out
