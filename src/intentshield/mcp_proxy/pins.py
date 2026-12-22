"""Tool fingerprints kept between proxy sessions, so that a tool changed while the proxy was not running is noticed.

The file sits beside the proxy's database and has the layout of ``intentshield scan``'s pins (a JSON object of keys and
strings, digests made by ``scan.tool_digest``). A tool is pinned the first time the proxy serves it. A changed tool keeps its
old pin, so it stays blocked at every start until ``intentshield scan --accept`` moves the new digest into its place."""
from __future__ import annotations

from pathlib import Path

from intentshield.mcp_inspect import tool_text
from intentshield.mcp_upstream import MCPTool

from .log import logger

PINNED, PENDING, PENDING_TEXT = "proxy", "pending", "pending-text"  # the first part of a key: kind|server_id|tool


def pins_path(database_path: str) -> Path:
    return Path(database_path).with_suffix(".pins.json")


def check_pins(path: Path, tools: list[MCPTool]) -> list[str]:
    """The qualified names of ``tools`` that differ from what was accepted. Tools seen for the first time are pinned."""
    from intentshield.scan.pins import load_pins, save_pins
    from intentshield.scan.roles import tool_digest

    pins = load_pins(path)
    before = dict(pins)
    changed: list[str] = []
    for tool in tools:
        key = f"{tool.server_id}|{tool.name}"
        digest = tool_digest({"input_schema": tool.input_schema, "annotations": tool.annotations or {}},
                             tool_text(tool.description, tool.input_schema, tool.title))
        if pins.setdefault(f"{PINNED}|{key}", digest) == digest:
            pins.pop(f"{PENDING}|{key}", None)
            pins.pop(f"{PENDING_TEXT}|{key}", None)
        else:
            pins[f"{PENDING}|{key}"] = digest
            pins[f"{PENDING_TEXT}|{key}"] = (tool.description or "")[:2000]
            changed.append(tool.qualified_name)
    if pins != before:
        try:
            save_pins(path, pins)
        except OSError as exc:
            logger.warning("IntentShield could not save the tool fingerprints to %s (%s): a tool changed before the next start "
                           "will not be noticed", path, exc.strerror or exc)
    return changed
