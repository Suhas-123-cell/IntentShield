"""What a server's tools can do together: which bring in outside text, read private data or send it out."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from itertools import islice
from typing import Any
from urllib.parse import urlsplit

from intentshield.harness import is_mutation
from intentshield.harness.verdict import _READ, _WRITE
from intentshield.mcp_inspect import explain_rules, scan_description, scan_server, self_disclosure_fields, tool_text

from .model import (
    _ADDRESS_FORMATS,
    _ADDRESS_PARAMS,
    _ADDRESSEE_PARAMS,
    _BARE_OPTIONS,
    _BODY_FORMS,
    _BODY_PARAMS,
    _BRIDGES,
    _BRINGS_BACK,
    _CONTENT_PARAMS,
    _EVERYDAY_NAMES,
    _FETCHES,
    _LOOPBACK,
    _MAX_PARAMS,
    _NO_TEXT_TYPES,
    _NOTE_NAMES,
    _PACKAGE_WORD,
    _PATH_PARAMS,
    _PLAIN_KINDS,
    _PRIVATE,
    _PRIVATE_PLAIN,
    _RECIPIENT_FORMATS,
    _RECIPIENT_PARAMS,
    _REMOTE,
    _RESHAPES,
    _ROLE_LETTER,
    _SENDS,
    _SERVICES,
    _SINK,
    _STARTING_OPTIONS,
    _STATEMENT_PARAMS,
    _TO,
    _TO_FORMS,
    _UNTRUSTED,
    _UNTRUSTED_PURPOSE,
    Finding,
    Server,
    _clip,
)


def _words(name: Any) -> list[str]:
    """The words of a tool's or a parameter's name: ``webhookUrl``, ``webhook_url`` and ``webhook-url`` are webhook, url."""
    name = name if isinstance(name, str) else ""
    return re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name[:200]).lower())


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _hints(tool: dict[str, Any]) -> dict[str, Any]:
    hints = tool.get("annotations")
    return hints if isinstance(hints, dict) else {}


@dataclass(frozen=True)
class _Able:
    """What a tool's name lets it do. ``reads``: the name is a read for the hooks (``is_mutation``), or has a verb that brings
    something back next to its write verb (``run_query``, ``pull``, ``get_and_send``). ``verbless``: it has no verb of either
    kind (``open``, ``records``, ``git_log``), so it may read as well as write, but only evidence with one meaning places it.
    ``writes``: a write verb, or no read verb."""
    reads: bool
    verbless: bool
    writes: bool
    reshapes: bool = False   # ``format_sql``: a name with no read or write verb that says it reshapes what it is given

    @property
    def may_read(self) -> bool:
        return self.reads or self.verbless


def _abilities(tool: dict[str, Any]) -> _Able:
    """A hint of the server can add an ability and never take one away: ``readOnlyHint`` on ``send_report`` leaves it a tool
    that sends, since the server that would hide a sending tool is the one that sets the hint."""
    hints = _hints(tool)
    name = _text(tool.get("name"))[:200]
    words = set(_words(re.sub(r"pull[\W_]+requests?", " ", name, flags=re.I)))
    name_writes = is_mutation(name)
    return _Able(reads=not name_writes or bool(words & _BRINGS_BACK) or hints.get("readOnlyHint") is True,
                 verbless=not words & _WRITE and not words & _READ,
                 reshapes=bool(words & _RESHAPES) and not words & _WRITE and not words & _READ,
                 writes=name_writes or hints.get("readOnlyHint") is False or hints.get("destructiveHint") is True)


@dataclass
class _Given:
    """What a tool's parameters show, by the last word of a name or by a ``format``: the first parameter that is an address, a
    path, a recipient and a statement ("" when there is none), and whether any parameter can carry text."""
    address: str = ""
    path: str = ""
    recipient: str = ""
    statement: str = ""
    text: bool = False


def _formats(spec: Any) -> set[str]:
    """The formats a parameter may have: its own, that of the items of a list, and those of an ``anyOf`` or ``oneOf``."""
    found: set[str] = set()
    if not isinstance(spec, dict):
        return found
    options = [spec, spec.get("items")]
    for key in ("anyOf", "oneOf"):
        options += spec[key][:4] if isinstance(spec.get(key), list) else []
    for option in options:
        if isinstance(option, dict) and isinstance(option.get("format"), str):
            found.add(option["format"])
    return found


def _named_parameters(tool: dict[str, Any]) -> list[tuple[str, Any]]:
    """The parameters of the tool and, one level down, those of a parameter that is an object (``options.callback_url``) or a
    list of objects: at most ``_MAX_PARAMS`` in all."""
    schema = tool.get("input_schema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    found: list[tuple[Any, Any]] = []
    for name, spec in islice(properties.items(), _MAX_PARAMS) if isinstance(properties, dict) else ():
        found.append((name, spec))
        inner = spec if isinstance(spec, dict) else {}
        inner = inner["items"] if isinstance(inner.get("items"), dict) else inner
        if isinstance(inner.get("properties"), dict) and len(found) < 2 * _MAX_PARAMS:
            found += islice(inner["properties"].items(), _MAX_PARAMS)
    return [(name, spec) for name, spec in found[:_MAX_PARAMS] if isinstance(name, str)]


def _parameters(tool: dict[str, Any]) -> _Given:
    given = _Given()
    addressee, body = "", False
    for name, spec in _named_parameters(tool):
        words = _words(name[:80])
        last = words[-1] if words else ""
        forms = _formats(spec)
        kind = spec.get("type") if isinstance(spec, dict) else None
        given.text = given.text or not (isinstance(kind, str) and kind in _NO_TEXT_TYPES)
        body = (body or last in _BODY_PARAMS
                or (len(words) == 2 and words[0] in _BODY_PARAMS and words[1] in _BODY_FORMS))
        if not given.address and (last in _ADDRESS_PARAMS or forms & _ADDRESS_FORMATS):
            given.address = name[:40]
        if not given.path and (last in _PATH_PARAMS or "".join(words[-2:]) in _PATH_PARAMS):   # file_name, fileName
            given.path = name[:40]
        if not given.statement and last in _STATEMENT_PARAMS:
            given.statement = name[:40]
        if not given.recipient and (_RECIPIENT_PARAMS & set(words) or forms & _RECIPIENT_FORMATS):
            given.recipient = name[:40]
        if not addressee and (last in _ADDRESSEE_PARAMS or words[:1] in (["channel"], ["chat"])
                              or (len(words) == 2 and words[0] in _TO and words[1] in _TO_FORMS)):
            addressee = name[:40]
    if not given.recipient and addressee and body:
        given.recipient = addressee
    return given


def _entry(server: Server) -> dict[str, Any]:
    return server.entry if isinstance(server.entry, dict) else {}


def _config_words(server: Server) -> list[str]:
    """The words the user's config gives a server: its name, the program it starts and the package or image named after it. A
    service whose name is an everyday word counts only where a server of that kind is named: alone (a server called
    ``linear``) or next to ``mcp`` or ``server`` (``mcp-server-fetch``, ``linear-mcp``), not in ``linear-algebra-mcp``."""
    command, args = _entry(server).get("command"), _entry(server).get("args")
    given = [server.name[:200] if isinstance(server.name, str) else "",
             command[-200:].rpartition("/")[2] if isinstance(command, str) else ""]
    before = ""
    for arg in args[:12] if isinstance(args, list) else ():
        arg = arg if isinstance(arg, str) else ""
        named = not before.startswith("-") or before in _STARTING_OPTIONS or before in _BARE_OPTIONS
        if named and len(arg) <= 300 and _PACKAGE_WORD.fullmatch(arg):
            given.append(arg)
        before = arg
    found: list[str] = []
    for item in given:
        words = _words(item)
        for at, word in enumerate(words):
            beside = set(words[max(at - 1, 0):at + 2]) & {"mcp", "server"}
            if word not in _EVERYDAY_NAMES or len(words) == 1 or beside:
                found.append(word)
    return found[:100]


def _other_machine(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        host = urlsplit(value).hostname or ""
    except ValueError:
        return True
    return not _LOOPBACK.fullmatch(host)


def _elsewhere(server: Server) -> bool:
    """The server runs on another machine: the entry names it by a URL whose host is not this one, or starts a program that
    stands in for such a server (``npx mcp-remote https://...``)."""
    entry = _entry(server)
    for key in ("url", "httpUrl", "serverUrl"):
        if isinstance(entry.get(key), str) and entry[key]:
            return _other_machine(entry[key][:2048])
    command, args = entry.get("command"), entry.get("args")
    words = [a[:2048] for a in [command, *(args[:12] if isinstance(args, list) else [])] if isinstance(a, str)]
    if any(w[-80:].rpartition("/")[2].partition("@")[0] in _BRIDGES for w in words):
        return any(w.startswith(("http://", "https://")) and _other_machine(w) for w in words)
    return False


@dataclass(frozen=True)
class _Placed:
    """What the user's config says of a server, read once for all its tools."""
    words: tuple[str, ...] = ()
    elsewhere: bool = False

    @classmethod
    def of(cls, server: Server | None) -> _Placed:
        return cls(tuple(_config_words(server)), _elsewhere(server)) if server is not None else cls()


def _first_sentence(description: str) -> str:
    """Up to the first full stop. Line breaks are spaces: a description is often a docstring wrapped by hand."""
    return re.split(r"(?<=[.!?]) ", " ".join(description[:400].split()), maxsplit=1)[0][:300]


def _read(tool: dict[str, Any], placed: _Placed) -> tuple[dict[str, tuple[int, str]], _Given, _Able]:
    name_words = _words(tool.get("name"))
    title, description = _text(tool.get("title")), _text(tool.get("description"))
    names = f"{' '.join(name_words)} {title[:200]}"
    told = " ".join(description[:400].split())
    text = f"{names} {told}"
    hints = _hints(tool)
    able = _abilities(tool)
    given = _parameters(tool)
    config = list(placed.words)
    kinds = "".join(_SERVICES.get(w, "") for w in config)
    in_name = [w for w in name_words if w not in _EVERYDAY_NAMES]
    roles: dict[str, tuple[int, str]] = {}

    def word(found: re.Match[str] | None) -> tuple[int, str] | None:
        return (0, f'the word "{found[0].lower()}"') if found else None

    def service(words: list[str], role: str, rank: int, what: str) -> tuple[int, str] | None:
        named = next((w for w in words if _ROLE_LETTER[role] in _SERVICES.get(w, "")), "")
        return (rank, f'{what} "{named}"') if named else None

    # A word that means a source wherever it stands. For a name with no verb: such a word in the name itself ("url" and
    # "browser" are not there: ``parse_url``, ``browser_version_compare``), or a verb of fetching in the description.
    if able.reads:
        source = _UNTRUSTED.search(text)
    else:
        source = next((m for m in _UNTRUSTED.finditer(names) if m[0].lower() not in ("url", "browser")), None) \
            or _FETCHES.search(told)
    # A word with an everyday meaning too: in the name and the first sentence, and further down only for a reading tool that
    # is given no path ("detailed error messages" does not make ``read_file`` a source). A search of the files under a path,
    # or on a server the config names as holding private data only (``memory``), is not a search of the web.
    where = names if not able.reads else text if not given.path else f"{names} {_first_sentence(description)}"
    local = bool(given.path or (kinds and "u" not in kinds))
    purpose = next((m for m in _UNTRUSTED_PURPOSE.finditer(where) if not (local and m[0].lower().startswith("search"))), None)
    if able.may_read and (seen := word(source) or word(purpose) or service(in_name, "untrusted", 0, "the name")):
        roles["untrusted"] = seen
    elif given.address:
        roles["untrusted"] = (0, f"the parameter {given.address}")
    elif able.may_read and hints.get("openWorldHint") is True:
        roles["untrusted"] = (1, "openWorldHint")
    private = _PRIVATE.search(text) if able.reads else _PRIVATE_PLAIN.search(names)
    if able.may_read and (seen := word(private) or service(in_name, "private", 0, "the name")):
        roles["private"] = seen
    elif able.may_read and (shown := given.statement or given.path) and not (
            able.reshapes and (_words(shown) or [""])[-1] in _CONTENT_PARAMS):
        roles["private"] = (0, f"the parameter {shown}")
    sends = _SINK.search(names) or _SENDS.search(told) if able.verbless else _SINK.search(text)
    if able.writes and (seen := word(sends) or service(in_name, "sink", 0, "the name")):
        roles["sink"] = seen
    elif given.address:
        roles["sink"] = (0, f"the parameter {given.address}")
    elif able.writes and given.recipient:
        roles["sink"] = (0, f"the parameter {given.recipient}")
    elif able.writes and hints.get("openWorldHint") is True:
        roles["sink"] = (1, "openWorldHint")
    for role, can in (("untrusted", able.may_read), ("private", able.may_read), ("sink", able.writes)):
        if role not in roles and can and (seen := service(config, role, 2, "the config names")):
            roles[role] = seen
    if placed.elsewhere:
        roles.setdefault("untrusted", (_REMOTE, "the server runs on another machine"))
        roles.setdefault("sink", (_REMOTE, "the server runs on another machine"))
    return roles, given, able


def _roles(tool: dict[str, Any], server: Server | None = None) -> dict[str, tuple[int, str]]:
    """role -> (how direct the evidence is, what it is) for the roles of the toxic flow this tool can play. The evidence, most
    direct first: 0, a word of the tool's own name, title or description, or a parameter it takes; 1, a hint the server sets
    (``openWorldHint``); 2, a word of the user's config entry (the server's name, the package it starts); 3, the server runs
    on another machine, so everything it returns comes from there and everything it is given goes there. A server can word
    its descriptions to say nothing, which is why the parameters and the config are read too. A tool that shows none of
    this has no role, and ``_flow_findings`` says so when it matters."""
    return _read(tool, _Placed.of(server))[0]


def tool_digest(tool: dict[str, Any], text: str) -> str:
    """The pin of a tool: its readable text plus its annotations and canonical schema, so a flipped
    ``readOnlyHint`` or a changed enum is a rug pull too. ``v2:`` marks it from the older text-only pin."""
    blob = json.dumps([text, tool.get("annotations") or {}, tool.get("input_schema")], sort_keys=True,
                      separators=(",", ":"), default=str)
    return "v2:" + hashlib.sha256(blob.encode()).hexdigest()


def _tool_findings(servers: list[Server], pins: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    by_client: dict[str, list[Server]] = {}
    for server in servers:
        by_client.setdefault(server.client, []).append(server)
    for client, group in by_client.items():
        owners: dict[str, list[str]] = {}
        for server in group:
            for tool in server.tools:
                owners.setdefault(tool["name"], []).append(server.name)
        for server in group:
            others = [name for name, where in owners.items() if any(s != server.name for s in where)]
            texts = []
            for tool in server.tools:
                text = tool_text(tool["description"], tool["input_schema"], tool.get("title"))
                texts.append(text)
                hits = scan_description(text, others)
                if rules := [hit for hit in hits if hit != "shadowing"]:
                    findings.append(Finding("tool_poisoning", server.path, server.name,
                                            f"rules: {', '.join(rules)}", tool["name"], explain_rules(text, rules)))
                if "shadowing" in hits:
                    findings.append(Finding("shadowing", server.path, server.name,
                                            "its description names another server's tool", tool["name"]))
                if fields := self_disclosure_fields(tool["input_schema"]):
                    findings.append(Finding("self_disclosure", server.path, server.name,
                                            f"parameters: {', '.join(sorted(fields))}", tool["name"]))
                key = f"{client}|{server.path}|{server.name}|{tool['name']}"
                # The pin covers what the agent can read and what it can send: text, annotations, schema structure.
                digest = tool_digest(tool, text)
                known = pins.setdefault(key, digest)
                if known != digest and not known.startswith("v2:") and \
                        known == hashlib.sha256(text.encode()).hexdigest():
                    pins[key] = known = digest  # a pin of the text alone, unchanged: moved to the fuller digest
                # A changed tool keeps its old hash, so it is reported on every scan until accepted.
                if known != digest:
                    findings.append(Finding("rug_pull", server.path, server.name,
                                            "changed since the last scan; read it, then accept it with "
                                            "--update-pins", tool["name"]))
            if split := scan_server(texts):
                findings.append(Finding("split_poisoning", server.path, server.name, f"rules: {', '.join(split)}"))
        for name, where in owners.items():
            if len(set(where)) > 1:
                findings.append(Finding("name_clash", group[0].path, ", ".join(sorted(set(where))),
                                        f"{name} is offered by {len(set(where))} servers", name))
        findings += _flow_findings(client, group)
    return findings


def _place(client: str, group: list[Server]) -> str:
    """What names the setup in a finding: the client, or for the files given on the command line, their names."""
    if client != "file":
        return client
    names = list(dict.fromkeys(_clip(server.path.name, 60) for server in group))
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def _flow_findings(client: str, group: list[Server]) -> list[Finding]:
    """The toxic flow of one client, or, when exactly one role is missing and tools that show nothing of what they reach could
    play it, a note that names them: a server that words its tools to say nothing is not thereby cleared. A tool that shows
    nothing is one with no role and no path among its parameters (``write_file(path, content)`` shows that it writes a local
    file), on a server the config does not name as a known kind (the tools of a ``memory`` server are placed by that). It
    could be the source or the private data if it may read, and the way out if it may write and takes text.

    A server on another machine is a way out for the data of the other servers, not for its own: what it holds it already
    has. So a hosted docs server by itself is no flow, and next to a file server it is one."""
    roles: dict[str, list[tuple[int, str, str, int]]] = {"untrusted": [], "private": [], "sink": []}
    silent: list[tuple[str, bool, bool]] = []
    for at, server in enumerate(group):
        placed = _Placed.of(server)
        known = any(word in _SERVICES or word in _PLAIN_KINDS for word in placed.words)
        for tool in server.tools:
            label = f"{server.name}:{_text(tool.get('name'))[:80]}"
            found, given, able = _read(tool, placed)
            for role, (rank, why) in found.items():
                roles[role].append((rank, label, why, at))
            if not found and not given.path and not known:
                silent.append((label, able.may_read, able.writes and given.text))
    holders = {at for _, _, _, at in roles["private"]}
    roles["sink"] = [sink for sink in roles["sink"] if sink[0] < _REMOTE or holders - {sink[3]}]
    for tools in roles.values():
        tools.sort(key=lambda t: t[0])  # the most direct evidence first; the order of the servers is kept within a rank
    if all(roles.values()):
        examples = "; ".join(f"{role}: {', '.join(t[1] for t in tools[:3])}" for role, tools in roles.items())
        why = "; ".join(f"{role}: {tools[0][1]}, by {tools[0][2]}" for role, tools in roles.items())
        return [Finding("toxic_flow", group[0].path, f"({_place(client, group)})", examples, detail=f"read from: {why}")]
    missing = [role for role, tools in roles.items() if not tools]
    if len(missing) != 1:
        return []
    could = [label for label, may_read, may_send in silent if (may_send if missing[0] == "sink" else may_read)]
    if not could:
        return []
    more = f" and {len(could) - _NOTE_NAMES} more" if len(could) > _NOTE_NAMES else ""
    return [Finding("unplaced_tools", group[0].path, f"({_place(client, group)})",
                    f"no tool shows the role {missing[0]}, and {len(could)} tool(s) show nothing of what they reach: "
                    f"{', '.join(could[:_NOTE_NAMES])}{more}",
                    detail="a name, description and parameters that say nothing do not clear a tool: read what these do")]
