"""``wrap --http``: the entry of an HTTP server with the proxy in front of it, and the way back.

The client starts the proxy, and the proxy connects to the server. The headers of the entry move to its ``env``, under the names
that the proxy's config refers to, so their values stay in the client's file and the client still fills in a ``${TOKEN}``.
"""
from __future__ import annotations

from typing import Any

URL_KEYS = ("url", "httpUrl", "serverUrl")   # Claude Code, Cursor, VS Code; Gemini CLI; Windsurf
_VARIABLE = "INTENTSHIELD_HEADER_"
# What an entry says when the client itself gets the credentials: the proxy has no part in that login.
_CLIENT_LOGIN = ("oauth", "auth", "authProviderType", "headersHelper", "targetAudience", "bearer_token_env_var",
                 "oauthClientId", "oauthScopes", "oauthGrantType", "oidc")


def url_key(server: dict[str, Any]) -> str:
    return next((key for key in URL_KEYS if server.get(key)), "")


def is_sse(server: dict[str, Any]) -> bool:
    return server.get("type") == "sse" or str(server.get(url_key(server))).rstrip("/").endswith("/sse")


def needs_bridge(server: dict[str, Any]) -> bool:
    """A program between the two could make it a server that the proxy takes (``records.BRIDGE_DOC``)."""
    return is_sse(server) or any(server.get(key) for key in _CLIENT_LOGIN)


def obstacle(server: dict[str, Any]) -> str:
    """Why the proxy cannot stand in front of this HTTP server as its entry is written, or ""."""
    if is_sse(server):
        return "it speaks SSE, which the proxy does not"
    if login := next((key for key in _CLIENT_LOGIN if server.get(key)), ""):
        return f"the client logs in to it ('{login}'), and the proxy cannot use that login"
    if other := next((key for key in ("command", "args", *URL_KEYS) if key != url_key(server) and key in server), ""):
        return f"its entry has a '{other}' beside the '{url_key(server)}', and only one of them can be what the client uses"
    headers = server.get("headers")
    if headers is not None and not (isinstance(headers, dict) and all(isinstance(v, str) for v in headers.values())):
        return "headers must be an object of strings"
    if not isinstance(server.get("env") or {}, dict):
        return "env must be an object"
    if taken := next((key for key in server.get("env") or {} if key.startswith(_VARIABLE)), ""):
        return f"its env has a variable {taken}, a name that the proxy uses itself"
    if not isinstance(server[url_key(server)], str):
        return "its url must be a string"
    return ""


def upstream(server: dict[str, Any]) -> dict[str, Any]:
    """The proxy's settings for the server. An empty header is not sent: the proxy refuses to start on an empty variable."""
    sent = {name: variable for name, variable in _variables(server).items() if server["headers"][name].strip()}
    return {"transport": "streamable_http", "url": server[url_key(server)], **({"headers_from_env": sent} if sent else {})}


def _variables(server: dict[str, Any]) -> dict[str, str]:
    return {name: f"{_VARIABLE}{number}" for number, name in enumerate(server.get("headers") or {}, 1)}


def wrapped(server: dict[str, Any], command: str, args: list[str]) -> dict[str, Any]:
    """The entry that starts the proxy instead. What the client keeps beside the address (``disabled``, ``timeout``) stays."""
    key, entry = url_key(server), dict[str, Any]()
    for name, value in server.items():
        if name == key:
            entry.update(command=command, args=args)
        elif name == "type":
            entry["type"] = "stdio"
        elif name not in ("headers", "env", *URL_KEYS):
            entry[name] = value
    env = {**(server.get("env") or {}),
           **{variable: server["headers"][name] for name, variable in _variables(server).items()}}
    return {**entry, "env": env} if env else entry


def record(server: dict[str, Any]) -> dict[str, Any]:
    """What ``unwrap`` needs beside the entry itself, without the value of a header."""
    kept = {"key": url_key(server), "url": server[url_key(server)], "headers": _variables(server), "env": "env" in server,
            "has_headers": "headers" in server,
            "empty": {key: server[key] for key in ("headers", "env") if key in server and not server[key]}}   # {} or null
    return {"remote": {**kept, **({"type": server["type"]} if "type" in server else {})}}


def recorded(config: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    """The one of ``records`` that ``config``, the proxy's settings for the server, was made from. An entry can have another name
    since, and two can have one address, so the headers must fit too: a header without a value is only in the record. With no
    such record, what the settings say."""
    headers = config.get("headers_from_env") or {}
    fitting = [kept for kept in records if headers.items() <= kept["headers"].items()]
    same = [kept for kept in fitting if kept["url"] == config["url"]]
    if kept := next((k for k in same if k["headers"] == headers), None) or next(iter(same or fitting[:1]), None):
        return {**kept, "url": config["url"]}
    return {"key": "url", "url": config["url"], "headers": headers, "has_headers": bool(headers), "type": "http"}


def restored(entry: dict[str, Any], kept: dict[str, Any]) -> dict[str, Any]:
    """The server's own entry again. A header's value is the one that the wrapped entry holds now."""
    server, env, empty = dict[str, Any](), dict(entry.get("env") or {}), kept.get("empty") or {}
    headers = {name: env.pop(variable) for name, variable in kept["headers"].items() if variable in env}
    for name, value in entry.items():
        if name == "command":
            server[kept["key"]] = kept["url"]
            if headers or kept.get("has_headers"):
                server["headers"] = headers or empty.get("headers", {})
        elif name == "type" and "type" in kept:
            server["type"] = kept["type"]
        elif name not in ("args", "env", "type"):
            server[name] = value
    if "type" in kept and "type" not in server:
        server["type"] = kept["type"]
    return {**server, "env": env or empty.get("env", {})} if env or kept.get("env") else server


def client_entry(entry: dict[str, Any], config: dict[str, Any]) -> dict[str, Any] | None:
    """A wrapped entry as the client would have it without the proxy. None when ``config``, the proxy's settings for the server,
    is not of an HTTP server."""
    if config.get("transport") != "streamable_http" or not config.get("url"):
        return None
    return restored(entry, recorded(config, []))
