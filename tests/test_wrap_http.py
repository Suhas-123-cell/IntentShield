"""``wrap --http``: the proxy in front of a server that the client reaches by url, and the entry back again with ``unwrap``."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from intentshield import doctor, install, scan
from intentshield.mcp_proxy import MCPProxyConfig
from intentshield.scan.launch import upstream_config

URL = "https://mcp.example.com/mcp"
PROXY = "/opt/is/bin/intentshield-mcp"
ENTRIES: dict[str, dict[str, Any]] = {
    "plain": {"url": URL},
    "claude": {"type": "http", "url": URL, "headers": {"Authorization": "Bearer ${TOKEN}", "X-Team": "a"}, "timeout": 5},
    "gemini": {"httpUrl": URL, "headers": {"X-Key": "k"}, "trust": False},
    "windsurf": {"disabled": True, "serverUrl": URL},
    "empty": {"url": URL, "headers": {}},
    "blank": {"url": URL, "headers": {"X-None": "", "X-One": "1"}, "env": {}},
    "null": {"url": URL + "?q=%C3%A9%20x", "headers": None, "env": None},
    "late": {"headers": {"X-One": "1"}, "url": URL, "type": "streamable-http", "env": {"A": "b"}},
}


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": ENTRIES}, indent=4), encoding="utf-8")
    return path


def _wrap(path: Path, **options: Any) -> install.Wrapped:
    return install.wrap(path, proxy=PROXY, allow_ephemeral=True, http=True, **options)


def _servers(path: Path) -> dict[str, dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["mcpServers"]


def _proxy_file(entry: dict[str, Any]) -> Path:
    return Path(entry["args"][-1])


def test_the_client_starts_the_proxy_and_keeps_the_header_values_itself(config):
    assert _wrap(config) == list(ENTRIES)
    entry = _servers(config)["claude"]
    assert entry == {"type": "stdio", "command": PROXY, "args": ["--transparent", "--config", str(_proxy_file(entry))],
                     "timeout": 5, "env": {"INTENTSHIELD_HEADER_1": "Bearer ${TOKEN}", "INTENTSHIELD_HEADER_2": "a"}}
    text = _proxy_file(entry).read_text(encoding="utf-8")
    assert "TOKEN" not in text and '"a"' not in text
    upstream = MCPProxyConfig.model_validate_json(text).upstreams[0]
    assert (upstream.transport, upstream.url) == ("streamable_http", URL)
    assert upstream.headers_from_env == {"Authorization": "INTENTSHIELD_HEADER_1", "X-Team": "INTENTSHIELD_HEADER_2"}


def test_an_empty_header_does_not_stop_the_proxy_from_starting(config):
    _wrap(config)
    entry = _servers(config)["blank"]
    assert json.loads(_proxy_file(entry).read_text(encoding="utf-8"))["upstreams"][0]["headers_from_env"] == {
        "X-One": "INTENTSHIELD_HEADER_2"}


@pytest.mark.parametrize("change", ["nothing", "the file", "the file and the proxy's settings are gone"])
def test_unwrap_gives_every_entry_back(config, change):
    before = config.read_text(encoding="utf-8")
    _wrap(config)
    expected = json.loads(before)["mcpServers"]
    if change != "nothing":   # the user changes a token and adds a server after the wrap
        data = json.loads(config.read_text(encoding="utf-8"))
        data["mcpServers"]["claude"]["env"]["INTENTSHIELD_HEADER_1"] = "Bearer new"
        data["mcpServers"]["mine"] = {"command": "x"}
        if "gone" in change:
            for entry in data["mcpServers"].values():
                if entry["command"] == PROXY:
                    _proxy_file(entry).unlink()
        config.write_text(json.dumps(data), encoding="utf-8")
        expected["claude"]["headers"]["Authorization"] = "Bearer new"
        expected["mine"] = {"command": "x"}
    assert install.unwrap(config) == list(ENTRIES)
    assert _servers(config) == expected
    assert (config.read_text(encoding="utf-8") == before) is (change == "nothing")


def test_unwrap_knows_a_renamed_entry_by_its_address_and_headers(config):
    _wrap(config)
    data = json.loads(config.read_text(encoding="utf-8"))
    entries = data["mcpServers"]
    entries["claude"], entries["other"] = entries.pop("gemini"), entries.pop("claude")
    config.write_text(json.dumps(data), encoding="utf-8")
    install.unwrap(config, ["other", "claude"])   # they have the same address
    assert _servers(config)["other"] == ENTRIES["claude"] and _servers(config)["claude"] == ENTRIES["gemini"]


def test_a_renamed_entry_keeps_the_key_of_its_address(config):
    config.write_text(json.dumps({"mcpServers": {"a": {"httpUrl": URL + "/a"}, "b": {"url": URL + "/b"}}}), encoding="utf-8")
    _wrap(config)
    entries = _servers(config)
    config.write_text(json.dumps({"mcpServers": {"b": entries["a"], "c": entries["b"]}}), encoding="utf-8")
    install.unwrap(config)
    assert _servers(config) == {"b": {"httpUrl": URL + "/a"}, "c": {"url": URL + "/b"}}


def test_unwrap_without_any_record_rebuilds_the_entry_from_the_proxy_s_settings(config):
    _wrap(config)
    install._backup_path(config, None).unlink()
    install.unwrap(config, ["claude", "plain"])
    assert _servers(config)["claude"] == ENTRIES["claude"]
    assert _servers(config)["plain"] == {"url": URL, "type": "http"}


@pytest.mark.parametrize("entry, why", [
    ({"type": "sse", "url": URL}, "SSE"), ({"url": "https://mcp.example.com/sse/"}, "SSE"),
    ({"url": URL, "oauth": {"clientId": "x"}}, "logs in to it ('oauth')"),
    ({"url": URL, "headersHelper": "./token.sh"}, "logs in to it ('headersHelper')"),
    ({"url": URL, "headers": ["X: 1"]}, "headers must be"), ({"url": URL, "headers": {"X": 1}}, "headers must be"),
    ({"url": 5}, "url must be"), ({"url": "${BASE}/mcp"}, "interpolation"),
    ({"url": "http://203.0.113.5/mcp"}, "plain HTTP"), ({"url": URL + "?api_key=k"}, "credential query"),
    ({"url": "https://u:p@mcp.example.com/mcp"}, "userinfo"), ({"url": "https://%BASE%/mcp"}, "interpolation"),
    ({"url": URL, "command": "echo"}, "'command' beside the 'url'"), ({"url": URL, "command": ""}, "'command' beside the 'url'"),
    ({"type": "stdio", "command": "x", "args": ["y"], "url": URL}, "'command' beside the 'url'"),
    ({"url": URL, "args": ["z"]}, "'args' beside the 'url'"), ({"url": URL, "httpUrl": URL}, "'httpUrl' beside the 'url'"),
    ({"url": URL, "headers": {"X": "1"}, "env": {"INTENTSHIELD_HEADER_1": "mine"}}, "INTENTSHIELD_HEADER_1"),
])
def test_a_server_the_proxy_cannot_reach_is_left_as_it_is_with_the_reason(config, capsys, entry, why):
    config.write_text(json.dumps({"mcpServers": {"s": entry, "ok": {"url": URL}}}), encoding="utf-8")
    done = _wrap(config)
    said = capsys.readouterr().out
    assert done == ["ok"] and done.skipped and _servers(config)["s"] == entry
    assert next(line for line in said.splitlines() if line.startswith("skipped s: ")).count(why) == 1


def test_without_the_option_an_http_server_is_skipped_and_the_option_named(config, capsys):
    done = install.wrap(config, proxy=PROXY, allow_ephemeral=True)
    assert not done and not done.skipped and _servers(config) == ENTRIES
    assert capsys.readouterr().out.count("wrap --http") == len(ENTRIES)


def test_a_codex_file_is_not_rewritten(tmp_path, config, capsys):
    path = tmp_path / "config.toml"
    path.write_text(f'[mcp_servers.s]\nurl = "{URL}"\n', encoding="utf-8")
    before = path.read_text(encoding="utf-8")
    assert _wrap(path).skipped and path.read_text(encoding="utf-8") == before
    assert "Write the entry by hand" in capsys.readouterr().out


def test_wrap_twice_and_a_dry_run_change_nothing_more(config, capsys):
    before = config.read_text(encoding="utf-8")
    assert _wrap(config, dry_run=True) == list(ENTRIES) and config.read_text(encoding="utf-8") == before
    _wrap(config)
    once = config.read_text(encoding="utf-8")
    assert not _wrap(config) and config.read_text(encoding="utf-8") == once
    assert "already wrapped" in capsys.readouterr().out


@pytest.mark.parametrize("http", [True, False])
@pytest.mark.parametrize("entry, page", [({"type": "sse", "url": URL}, "over-sse"),
                                         ({"url": URL, "oauth": {"clientId": "x"}}, "over-sse"),
                                         ({"url": URL, "headers": ["X: 1"]}, "real-mcp-proxy")])
def test_a_server_that_a_bridge_can_reach_is_sent_to_the_page_about_it(config, capsys, entry, page, http):
    config.write_text(json.dumps({"mcpServers": {"s": entry}}), encoding="utf-8")
    install.wrap(config, proxy=PROXY, allow_ephemeral=True, http=http)
    said = next(line for line in capsys.readouterr().out.splitlines() if "s: " in line)
    assert page in said and "intentshield/blob/main/docs/" in said.lower()


def test_the_command_takes_the_option_and_says_what_a_login_needs(config, capsys, monkeypatch):
    monkeypatch.setattr(install.hooks, "executable", lambda name: PROXY)
    from intentshield.__main__ import main

    with pytest.raises(SystemExit) as done:
        main(["wrap", "--http", str(config), "--allow-ephemeral"])
    assert done.value.code == 0
    said = capsys.readouterr().out
    assert "OAuth" in said and "PATH and HOME" not in said and _servers(config)["plain"]["command"] == PROXY


def test_scan_reaches_a_wrapped_server_as_its_client_would(config):
    direct = {s.name: upstream_config(s) for s in scan.discover(Path.home(), config.parent, [config])}
    _wrap(config)
    wrapped = {s.name: upstream_config(s) for s in scan.discover(Path.home(), config.parent, [config])}
    del direct["blank"]["headers"]["X-None"]   # type: ignore[index]  # the empty header, which the proxy does not send either
    assert wrapped == direct


def test_doctor_counts_a_wrapped_server_as_behind_the_proxy(config, capsys):
    path = config.with_name(".mcp.json")
    path.write_text(json.dumps({"mcpServers": {"on": {"url": URL}, "off": {"url": URL}}}), encoding="utf-8")
    _wrap(path, servers=["on"])
    capsys.readouterr()
    doctor.doctor(Path.home(), config.parent, Path.home() / ".intentshield" / "hooks.db")
    said = capsys.readouterr().out
    assert "1 server(s) behind the proxy (on)" in said and "1 HTTP or SSE server(s) (off) are not behind the proxy" in said
