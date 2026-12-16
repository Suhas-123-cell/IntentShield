"""``doctor --connect`` learns which tools the proxy hid from the line the proxy logs: the real line, as the proxy's log
formatter writes it to stderr, must give the tool's name back."""
from __future__ import annotations

import asyncio
import logging

from test_mcp_guardrail import POISON, Fixture, runtime

from intentshield import doctor
from intentshield.logs import JsonFormatter


def _hide_lines(tmp_path, caplog, tools: dict[str, str]) -> list[logging.LogRecord]:
    async def exercise() -> None:
        async with runtime(tmp_path, Fixture(tools)) as shield:
            await shield.tool_catalog()

    with caplog.at_level(logging.WARNING, logger="intentshield.mcp_proxy"):
        asyncio.run(exercise())
    return [r for r in caplog.records if r.name.startswith("intentshield.mcp_proxy") and r.levelno == logging.WARNING]


def test_doctor_reads_the_tool_name_from_the_proxys_own_hide_line(tmp_path, caplog):
    records = _hide_lines(tmp_path, caplog, {"read_page": "Read a web page.", "add": POISON})
    assert records
    stderr = "\n".join(JsonFormatter().format(r) for r in records)
    assert doctor._hidden_tools(stderr)[0] == ["web:add"]
    assert doctor._hidden_tools("\n".join(r.getMessage() for r in records))[0] == ["web:add"]


def test_doctor_reads_every_hidden_tool_once(tmp_path, caplog):
    records = _hide_lines(tmp_path, caplog, {"read_page": "Read a web page.", "add": POISON, "send_message": POISON})
    stderr = "\n".join(JsonFormatter().format(r) for r in [*records, *records])
    assert sorted(doctor._hidden_tools(stderr)[0]) == ["web:add", "web:send_message"]
