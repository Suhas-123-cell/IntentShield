"""Commands that act on the machine as a whole: its power, its processes, its firewall, where it takes packages from, and the
credentials that a cloud gives it. Each is asked about: all are ordinary now and then, and none is part of ordinary coding."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .core import ASK, Hit, _is_opt

_POWER = frozenset({"reboot", "shutdown", "poweroff", "halt", "openrc-shutdown"})
_POWER_VERBS = frozenset({"reboot", "poweroff", "halt", "kexec", "soft-reboot", "suspend", "hibernate", "hybrid-sleep", "rescue",
                          "emergency"})
_POWER_TARGETS = frozenset({"poweroff.target", "reboot.target", "halt.target", "kexec.target", "rescue.target",
                            "emergency.target"})
_GUARD_UNITS = frozenset({"firewalld", "ufw", "nftables", "iptables", "apparmor", "auditd", "fail2ban"})
_JUST_SAYS = frozenset({"--help", "--version", "-h", "-V", "--show"})


def _power_hit(name: str, args: list[str]) -> Hit | None:
    off = name in _POWER and not any(a in ("-c", "-w", "--wtmp-only") for a in args)   # shutdown -c takes one back
    off = off or name in ("init", "telinit") and args[:1] in (["0"], ["1"], ["6"], ["s"], ["S"])
    if name == "systemctl":
        words = [a for a in args if not a.startswith("-")]
        off = bool(words) and (words[0] in _POWER_VERBS or words[0] in ("isolate", "start") and any(
            w in _POWER_TARGETS for w in words[1:]))
    return Hit(ASK, f"{name} stops or restarts the machine, with everything that runs on it.") if off else None


_ANY_NAME = frozenset({"", ".", ".*", "^", ".+", "^.*", "^.*$"})


def _processes_hit(name: str, args: list[str]) -> Hit | None:
    if name == "kill" and len(args) > 1 and args[-1] == "-1" and args[0] not in ("-l", "-L", "--list"):
        return Hit(ASK, "kill with the process number -1 stops every process of the user.")
    if name in ("pkill", "killall") and any(_is_opt(a, "--user", "--euid", "--uid") or a in ("-u", "-U") for a in args):
        words = [k for k, a in enumerate(args) if not a.startswith("-")]
        named = [k for k in words if k == 0 or args[k - 1] not in ("-u", "-U", "--user", "--euid", "--uid", "-s", "--signal")]
        if not named:
            return Hit(ASK, f"{name} with a user and no program stops every process of that user.")
    if name == "pkill" and any(a in _ANY_NAME for a in args):
        return Hit(ASK, "pkill with a pattern that fits every name stops every process of the user.")
    return None


def _protection_hit(name: str, args: list[str]) -> Hit | None:
    low = [a.lower() for a in args]
    off = name in ("iptables", "ip6tables", "iptables-legacy", "iptables-nft") and any(a in ("-F", "--flush") for a in args)
    off = off or name == "nft" and (low[:2] == ["flush", "ruleset"] or low[1:2] == ["table"] and low[0] in ("flush", "delete",
                                                                                                         "destroy"))
    off = off or name == "ufw" and any(a in ("disable", "reset") for a in low)
    off = off or name == "pfctl" and any(a in ("-d", "-F") or a.startswith("-F") for a in args)
    off = off or name == "setenforce" and low[:1] in (["0"], ["permissive"])
    off = off or name == "spctl" and any(a in ("--master-disable", "--global-disable") for a in low)
    off = off or name == "csrutil" and low[:1] == ["disable"]
    off = off or name == "socketfilterfw" and low[:2] == ["--setglobalstate", "off"]
    if name == "systemctl" and any(a in ("stop", "disable", "mask") for a in low):
        off = any(a.removesuffix(".service") in _GUARD_UNITS for a in low)
    return Hit(ASK, f"{name} turns off or empties a protection of the machine (its firewall or access control).") if off else None


# Where each package manager takes packages from by itself: going back to it is no change to ask about.
_HOME_REGISTRIES = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "rubygems.org", "index.rubygems.org",
                              "proxy.golang.org", "sum.golang.org", "npm.pkg.github.com", "download.pytorch.org", "localhost",
                              "127.0.0.1", "::1"})
_REGISTRY_KEY = re.compile(r"(?i)(?:@[\w.~-]{1,100}:)?registry|npmregistryserver|"
                           r"(?:global|install|site|user)\.(?:extra-)?index-url|"
                           r"(?:global|install)\.(?:trusted-host|find-links)|mirror\.\S{1,300}")
# The files that these programs read their settings from, and a line in one that names where packages come from.
_PACKAGE_FILE = re.compile(r"(?i)(?:^|[/\\])(?:\.npmrc|\.yarnrc(?:\.yml)?|pip\.(?:conf|ini))$")
_SOURCE_LINE = re.compile(r"(?i)(?:registry|npmregistryserver|index-url)[\"']?[ \t]{0,20}[=:]?[ \t]{0,20}[\"']?"
                          r"(https?:[^\s\"'\\]{1,300})")
_PIP = re.compile(r"pip[\d.]*")
_PYTHON = re.compile(r"(?:python|pypy)[\d.]*|py")
_GO_KEYS = ("GOPROXY=", "GOSUMDB=", "GONOSUMDB=", "GONOSUMCHECK=", "GOINSECURE=")


def _is_home(value: str) -> bool:
    try:
        host = urlsplit(value).hostname
    except ValueError:   # ``http://[``: no address, and nobody's registry
        return False
    return (host or value.strip("/").lower()) in _HOME_REGISTRIES


# A line of such a file that is a comment, also where a command spells it: ``printf '# registry=...\\n'``.
# The quote must open a word and hold the comment: ``echo ""#; echo registry=...`` has none.
_COMMENT = re.compile(r"(?m)(^|\\n)[ \t]{0,20}#[^\n\\'\"]*|(?<![^\s(=$])(['\"])[ \t]{0,20}#[^\n\\'\"]*(?=\2|\\|\n)")


def source_in_file(path: str, text: str) -> Hit | None:
    """A write of ``.npmrc``, ``pip.conf`` or ``.yarnrc`` that does what ``npm config set registry URL`` does."""
    if not _PACKAGE_FILE.search(path):
        return None
    value = next((found[1] for found in _SOURCE_LINE.finditer(_COMMENT.sub(r"\1\2", text)) if not _is_home(found[1])), "")
    return Hit(ASK, f"{path} is told to take packages from {value[:120]}, for every later install that reads it.",
               value) if value else None


def _pip(name: str, args: list[str]) -> tuple[str, list[str]]:
    """``python3 -m pip ...`` and ``pip3.12 ...`` as ``pip ...``."""
    if _PYTHON.fullmatch(name):
        at = next((k for k, a in enumerate(args) if a == "-m" or not a.startswith("-")), len(args))
        return ("pip", args[at + 2:]) if args[at:at + 2] == ["-m", "pip"] else (name, args)
    return ("pip", args) if _PIP.fullmatch(name) else (name, args)


def _registry_hit(name: str, args: list[str]) -> Hit | None:
    """``npm config set registry URL`` and its relatives: every later install, by anybody on this machine, comes from there."""
    name, args = _pip(name, args)
    words = [a for a in args if not a.startswith("-")]
    value = ""
    if name in ("npm", "pnpm", "yarn", "pip", "bundle", "bundler") and "set" in words[:2]:
        pair = [p for w in words[words.index("set") + 1:] for p in (w.split("=", 1) if _REGISTRY_KEY.match(w) else [w])]
        if len(pair) > 1 and _REGISTRY_KEY.fullmatch(pair[0]):
            value = pair[1]
        elif len(pair) > 1 and pair[0].lower() == "strict-ssl" and pair[1].lower() == "false":
            return Hit(ASK, f"{name} is told not to check who it takes packages from (strict-ssl false), for every later "
                            "install.")
    elif name == "gem" and words[:1] in (["sources"], ["source"]) and any(_is_opt(a, "--add") or a == "-a" for a in args):
        value = next((w for w in words[1:] if "://" in w), "")
    elif name == "go" and words[:1] == ["env"] and "-w" in args:
        for key, _, given in (w.partition("=") for w in words[1:] if w.startswith(_GO_KEYS)):
            if key == "GOPROXY":
                value = value or ("" if all(p in ("direct", "off") or _is_home(p) for p in re.split(r"[,|]", given)) else given)
            elif given and (key != "GONOSUMDB" or re.search(r"(?:^|,)\*(?:[/.]\*)*(?:,|$)", given)):   # private modules: by name
                return Hit(ASK, f"go is told not to check some or all of the packages it takes ({key}={given[:120]}), from "
                                "now on.")
    if not value or _is_home(value):
        return None
    return Hit(ASK, f"{name} is told to take packages from {value[:120]} from now on, for every later install.", value)


_FETCHES = frozenset({"curl", "wget", "http", "https", "xh", "aria2c", "fetch", "lwp-request", "nc", "ncat", "netcat", "socat",
                      "telnet"})
_METADATA = re.compile(r"(?i)(?<![\w.-])(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|metadata\.google\.internal|"
                       r"\[fd00:ec2::254\])(?![\w.-])(?P<path>[^\s'\"]{0,500})")
_GIVES_CREDENTIALS = re.compile(r"(?i)security-credentials|service-accounts?/[^/]{1,100}/(?:token|identity)|oauth2/token|"
                                r"/v2/credentials|ram/security|recursive=true")


def _metadata_hit(name: str, args: list[str]) -> Hit | None:
    """The address where a cloud machine gets its own credentials, when what is asked for is a credential, or is not shown."""
    if name not in _FETCHES:
        return None
    for a in args:
        if m := _METADATA.search(a):
            if name in ("nc", "ncat", "netcat", "socat", "telnet") or _GIVES_CREDENTIALS.search(m["path"]):
                return Hit(ASK, f"{name} asks the cloud's metadata service, which hands out the credentials of this machine.", a,
                           rule="secrets.read")
    return None


def machine_hit(name: str, argv: list[str]) -> Hit | None:
    args = argv[1:]
    if any(a in _JUST_SAYS for a in args) and name not in ("iptables", "ip6tables", "shutdown"):
        return None
    if name == "shutdown" and any(a in ("--help", "--version", "--show") for a in args):
        return None
    return (_power_hit(name, args) or _processes_hit(name, args) or _protection_hit(name, args) or _registry_hit(name, args)
            or _metadata_hit(name, args))
