"""The report of ``intentshield scan``, as text and as SARIF."""
from __future__ import annotations

import hashlib
import json
import shlex
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

from intentshield.install import _HOOK, opencode, settings_path

from .model import _HOOK_SETTINGS, ADVICE, ERROR, RULES, WARNING, Finding, Server, _plain


def _hook_commands(node: Any) -> Iterator[Any]:
    """Every hook entry (a dict with a ``command``) of a settings file's ``hooks`` value, however the client
    nests them: a list of groups each holding a ``hooks`` list (Claude Code, Gemini CLI, Codex CLI), or a list
    of entries (Cursor)."""
    if isinstance(node, dict):
        if "command" in node:
            yield node
        for child in node.values():
            yield from _hook_commands(child)
    elif isinstance(node, list):
        for child in node:
            yield from _hook_commands(child)


def guarded(client: str, home: Path) -> bool:
    """Whether a hook entry of ``client`` runs ``intentshield-hook``: the settings are parsed, so a file that
    only mentions the name (a comment, a removed entry's note) does not count."""
    rel = _HOOK_SETTINGS.get(client)
    if not rel:
        return False
    try:
        harness = {"claude-code": "claude", "codex": "codex", "copilot-cli": "copilot", "opencode": "opencode"}.get(client)
        path = settings_path(harness, "user", home) if harness else home / rel   # where CLAUDE_CONFIG_DIR and the like point
        if harness == "opencode":
            return opencode.read_plugin(path) is not None
        text = path.read_text(encoding="utf-8")
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except (OSError, ValueError):
        return False
    hooks = data.get("hooks") if isinstance(data, dict) else None
    for entry in _hook_commands(hooks):
        try:
            argv = shlex.split(entry["command"]) if isinstance(entry["command"], str) else []
        except ValueError:
            continue
        if argv and Path(argv[0]).stem == _HOOK:
            return True
    return False


def _artifact(path: Path) -> dict[str, str]:
    """Where a finding is: a path below the working directory with the base id GitHub code scanning reads, else the absolute
    file address (a config in the user's home is not part of the repository)."""
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(Path.cwd().resolve())
    except ValueError:
        return {"uri": resolved.as_uri()}
    return {"uri": quote(relative.as_posix()), "uriBaseId": "%SRCROOT%"}


def _fingerprint(f: Finding, location: dict[str, str], nth: int = 0) -> str:
    """The same for the same finding on every run, so that a code scanning alert is kept and can be dismissed: the rule, the
    server, the tool and the file (not the words of the message, which can change with the version). ``nth`` tells apart
    findings that share all four (two credentials in one entry): the first keeps the plain key."""
    key = "\0".join((f.rule, f.server, f.tool or "", location["uri"]) + ((str(nth),) if nth else ()))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def sarif(findings: list[Finding]) -> dict[str, Any]:
    from intentshield import __version__

    results: list[dict[str, Any]] = []
    seen: dict[tuple[str, str, str, str], int] = {}
    for f in findings:
        location = _artifact(f.path)
        same = (f.rule, f.server, f.tool or "", location["uri"])
        nth = seen[same] = seen.get(same, -1) + 1
        text = f"{f.server}{':' + f.tool if f.tool else ''}: {f.message}"
        results.append({"ruleId": f.rule, "level": f.level,
                        "message": {"text": f"{text}\n{f.detail}" if f.detail else text},
                        "locations": [{"physicalLocation": {"artifactLocation": location}}],
                        "partialFingerprints": {"intentshieldFinding/v1": _fingerprint(f, location, nth)}})
    run: dict[str, Any] = {
        "tool": {"driver": {"name": "intentshield scan", "version": __version__,
                            "informationUri": "https://github.com/Suhas-123-cell/IntentShield",
                            "rules": [{"id": rule, "shortDescription": {"text": text}, "help": {"text": ADVICE[rule]},
                                       "defaultConfiguration": {"level": level}}
                                      for rule, (level, text) in RULES.items()]}},
        "results": results}
    if any("uriBaseId" in r["locations"][0]["physicalLocation"]["artifactLocation"] for r in results):
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": Path.cwd().resolve().as_uri().rstrip("/") + "/"}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def report(servers: list[Server], findings: list[Finding], home: Path, connected: bool = True) -> str:
    lines = []
    not_started = False
    for client in dict.fromkeys(s.client for s in servers):
        group = [s for s in servers if s.client == client]
        state = ", IntentShield hooks installed" if guarded(client, home) else ""
        tools = f", {sum(len(s.tools) for s in group)} tool(s)" if connected else ""
        lines.append(f"{client}: {sum(s.name != '(config)' for s in group)} server(s){tools}{state}")
        for server in group:
            skipped = bool(server.skipped and connected)
            not_started = not_started or skipped
            status = f"not scanned: {server.error}" if server.error else \
                "not started (config in the current directory)" if skipped else \
                f"{len(server.tools)} tool(s)" if connected else "config only"
            lines.append(f"  {server.name}  {server.path}  [{status}]")
    if not_started:  # one hint for all of them, not the same sentence on every line
        held = next(s.path for s in servers if s.skipped)
        try:
            named = held.resolve().relative_to(Path.cwd().resolve())
        except ValueError:
            named = held
        lines.append("Servers named by a config in the current directory are code the repository chose, so they are not started. "
                     f"To start them, run `intentshield scan --connect-project`, or only one file: `intentshield scan {named}`.")
    for f in sorted(findings, key=lambda f: ("error", "warning", "note").index(f.level)):
        if f.rule != "not_scanned":
            lines.append(f"{f.level.upper():7} {f.rule}: {f.server}{':' + f.tool if f.tool else ''}: {f.message}")
            if f.detail:
                lines.append(f"        {f.detail}")
            if f.rule == "toxic_flow":   # the one finding that is a property of the setup, not a fault in a file
                lines.append(f"        {RULES[f.rule][1]} {ADVICE[f.rule]} (docs/layers.md, \"What a scan finding means\")")
    errors = sum(f.level == ERROR for f in findings)
    warnings = sum(f.level == WARNING for f in findings)
    # A config that could not be read is not a server: the line for it says what is wrong, and starting nothing would not help.
    real = [s for s in servers if s.name != "(config)"]
    unreadable = len(servers) - len(real)
    left = sum(1 for s in real if s.error or (s.skipped and connected))
    failed = any(s.error for s in real)  # a server held back for being in this directory has its own hint above
    head = f"{len(real)} server(s) checked" if not left else \
        f"{len(real) - left} of {len(real)} server(s) checked, {left} not scanned" \
        + (" (--no-connect checks the configs without starting them)" if failed and connected else "")
    if unreadable:
        head += f", {unreadable} config(s) not readable"
    if servers and real and not connected:   # "0 warning(s)" would read as a clean bill: the tools were never listed
        lines.append("tools not read (--no-connect): the poisoning, rug-pull and toxic-flow checks did not run")
    lines.append(f"{head}: {errors} error(s), {warnings} warning(s)" if servers else "no MCP configs found")
    return "\n".join(_plain(line) for line in lines)
