"""The hashes of the tools seen before (``~/.intentshield/scan-pins.json``), and accepting a tool that a proxy blocks."""
from __future__ import annotations

import json
import os
import shlex
import sys
import tempfile
from pathlib import Path

from intentshield import credentials, translation

from .model import _clip, _plain


def load_pins(path: Path) -> dict[str, str]:
    """The saved tool hashes. A file that cannot be read as a {key: hash} object is not trusted as a baseline
    and is not lost either: it is copied to ``.bak`` before the next save replaces it, and the user is told."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        print(f"intentshield scan: cannot read {path} ({exc}); starting without a baseline", file=sys.stderr)
        return {}
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
            raise ValueError("not an object of tool keys and hashes")
    except ValueError as exc:
        backup = path.with_name(path.name + ".bak")
        try:
            backup.write_text(text, encoding="utf-8")
        except OSError:
            pass
        print(f"intentshield scan: {path} is not a valid pins file ({exc}); its tools are treated as new, "
              f"and the old file is kept as {backup}", file=sys.stderr)
        return {}
    return data


def save_pins(path: Path, pins: dict[str, str]) -> None:
    """Atomic and private (0600): a scan interrupted or run twice at once never leaves half a baseline."""
    translation.private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(pins, indent=1, sort_keys=True))
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def waiting_changes(directory: Path) -> list[tuple[Path, str, dict[str, str]]]:
    """(pins file, server id, {tool: the description it has now}) for each server whose changed tools a proxy is holding back.
    ``directory`` is where ``intentshield wrap`` puts its proxies. Reads only: a file that does not parse is left out."""
    found: list[tuple[Path, str, dict[str, str]]] = []
    for path in sorted(directory.glob("*.pins.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            continue
        servers: dict[str, dict[str, str]] = {}
        for key in sorted(data) if isinstance(data, dict) else ():
            kind, _, name = key.partition("|")
            server_id, _, tool = name.partition("|")
            if kind == "pending" and tool:
                servers.setdefault(server_id, {})[tool] = str(data.get(f"pending-text|{name}", ""))
        found += [(path, server_id, tools) for server_id, tools in servers.items()]
    return found


def accept_command(path: Path, server_id: str, waiting: list[tuple[Path, str, dict[str, str]]]) -> str:
    """The command that accepts ``server_id``'s changed tools; it names the pins file only when two proxies hold that name."""
    command = f"intentshield scan --accept {shlex.quote(_plain(server_id))}"
    twice = sum(other == server_id for _, other, _ in waiting) > 1
    return f"{command} --pins {shlex.quote(str(path))}" if twice else command


def held_back_lines(waiting: list[tuple[Path, str, dict[str, str]]]) -> list[tuple[Path, str, str]]:
    """(pins file, what the proxy holds back and how it reads now, the command that accepts it) for each server."""
    lines = []
    for path, server_id, tools in waiting:
        texts = "; ".join(f"{name} now reads: {_clip(credentials.mask(' '.join(text.split())), 300)}"
                          for name, text in tools.items())
        lines.append((path, _plain(f"the proxy blocks {len(tools)} tool(s) of {server_id} that changed since you accepted them "
                                   f"({texts})"), accept_command(path, server_id, waiting)))
    return lines


def accept(server_id: str, path: Path) -> int:
    """``--accept SERVER``: with no ``--pins``, the pins file of the wrapped server of that name is found."""
    state = Path.home() / ".intentshield"
    if path != state / "scan-pins.json":
        return accept_changes(server_id, path)
    waiting = waiting_changes(state / "proxies")
    held = [pins for pins, name, _ in waiting if name == server_id]
    if len(held) > 1:
        print(f"intentshield scan: {len(held)} proxies hold back tools of a server named {_plain(server_id)}; name the one you "
              "mean:", *(accept_command(pins, server_id, waiting) for pins in held), sep="\n  ", file=sys.stderr)
        return 2
    if not held and waiting:
        print(f"intentshield scan: no changed tool of {_plain(server_id)} is held back. These are:",
              *(command for _, _, command in held_back_lines(waiting)), sep="\n  ", file=sys.stderr)
        return 2
    return accept_changes(server_id, held[0] if held else path)


def accept_changes(server_id: str, path: Path) -> int:
    """Takes what the MCP proxy saw last (``mcp_proxy.pins``) as the accepted form of each of ``server_id``'s changed tools."""
    pins = load_pins(path)
    prefix = f"pending|{server_id}|"
    waiting = sorted(key.removeprefix(prefix) for key in pins if key.startswith(prefix))
    if not waiting:
        print(f"intentshield scan: no changed tool of {_plain(server_id)} is waiting in {path}. The proxy's log names the server "
              "and the --pins file", file=sys.stderr)
        return 2
    lines = []
    for name in waiting:
        key = f"{server_id}|{name}"
        pins[f"proxy|{key}"] = pins.pop(prefix + name)
        description = " ".join(pins.pop(f"pending-text|{key}", "").split())
        shown = _clip(credentials.mask(description), 600)
        lines.append(_plain(f"accepted {server_id}:{name}; its description now reads: {shown}"))
    try:
        save_pins(path, pins)
    except OSError as exc:
        print(f"intentshield scan: could not save {path} ({exc.strerror or exc}); nothing was accepted", file=sys.stderr)
        return 1
    print("\n".join(lines) + "\nRestart the client so that the proxy reads this.")
    return 0
