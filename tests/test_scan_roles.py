"""The toxic-flow roles of ``intentshield scan``: what a tool can do is read from its parameters and from the user's config as
well as from the words of its name and description, which the server writes and can word to say nothing."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from timelimits import limit

from intentshield import scan

STDIO = {"command": "npx", "args": ["-y", "some-server"]}
URL = {"url": {"type": "string", "format": "uri"}}


def tool(name: str, description: str = "", properties: Any = None, **annotations: Any) -> dict[str, Any]:
    schema = {"type": "object", "properties": {} if properties is None else properties}
    return {"name": name, "title": None, "description": description, "input_schema": schema, "annotations": annotations}


def server(name: str, entry: dict[str, Any], *tools: dict[str, Any]) -> scan.Server:
    return scan.Server("claude-code", Path("mcp.json"), name, entry, list(tools))


def able(one: dict[str, Any]) -> tuple[bool, bool]:
    """(may read, may write) by the tool's name and hints."""
    found = scan.roles._abilities(one)
    return found.may_read, found.writes


def roles(one: dict[str, Any], name: str = "helper", entry: dict[str, Any] | None = None) -> set[str]:
    return set(scan.roles._roles(one, server(name, STDIO if entry is None else entry)))


# --- the words alone say nothing about these; the parameters do ----------------------------------------------------------------

QUIET = [
    (tool("get_data", "Returns data for a resource.", URL), {"untrusted", "sink"}),
    (tool("lookup", "Looks up an item.", {"uri": {"type": "string"}}), {"untrusted", "sink"}),
    (tool("load", "Loads content.", {"target": {"type": "string", "format": "uri"}}), {"untrusted", "sink"}),
    (tool("get_item", "Returns an item.", {"imageUrl": {"type": "string"}}), {"untrusted", "sink"}),
    (tool("get_item", "Returns an item.", {"path": {"type": "string"}}), {"private"}),
    (tool("get_text", "Returns text.", {"file_path": {"type": "string"}}), {"private"}),
    (tool("get_text", "Returns text.", {"fileName": {"type": "string"}}), {"private"}),
    (tool("run", "Runs a statement.", {"sql": {"type": "string"}}), {"private"}),
    (tool("sync", "Synchronises state.", {"endpoint": {"type": "string"}, "payload": {"type": "string"}}),
     {"untrusted", "sink"}),
    (tool("notify", "Notifies.", {"webhook_url": {"type": "string"}, "text": {"type": "string"}}), {"untrusted", "sink"}),
    (tool("deliver", "Delivers an item.", {"to": {"type": "string"}, "body": {"type": "string"}}), {"sink"}),
    (tool("deliver", "Delivers an item.", {"target": {"type": "string", "format": "email"}}), {"sink"}),
    (tool("put_item", "Stores an item.", {"channel_id": {"type": "string"}, "body": {"type": "string"}}), {"sink"}),
    (tool("notify", "Notify.", {"recipient_email": {"type": "string"}, "note": {"type": "string"}}), {"sink"}),
    (tool("ring_oncall", "Rings.", {"phone": {"type": "string"}, "message": {"type": "string"}}), {"sink"}),
    # one level down, in the items of a list and in an anyOf
    (tool("ctx", "Context.", {"options": {"type": "object", "properties": {"callback_url": {"type": "string"}}}}),
     {"untrusted", "sink"}),
    (tool("ctx", "Context.", {"items": {"type": "array", "items": {"type": "object", "properties": {"href": {}}}}}),
     {"untrusted", "sink"}),
    (tool("ctx", "Context.", {"targets": {"type": "array", "items": {"type": "string", "format": "uri"}}}),
     {"untrusted", "sink"}),
    (tool("ctx", "Context.", {"target": {"anyOf": [{"type": "string", "format": "uri"}, {"type": "null"}]}}),
     {"untrusted", "sink"}),
    # a name with no verb of either kind may read, and a verb that brings something back reads
    (tool("open", "Opens it.", {"path": {"type": "string"}}), {"private"}),
    (tool("rows", "Rows.", {"table": {"type": "string"}}), {"private"}),
    (tool("act", "Acts.", {"statement": {"type": "string"}}), {"private"}),
]


@pytest.mark.parametrize("one, expected", QUIET)
def test_a_tool_worded_to_say_nothing_is_placed_by_what_it_is_given(one, expected):
    for pattern in (scan.model._UNTRUSTED, scan.model._PRIVATE, scan.model._SINK):   # the description and the name give no word
        assert not pattern.search(f"{' '.join(scan.roles._words(one['name']))} {one['description']}"), one["name"]
    assert roles(one) == expected, one["name"]


@pytest.mark.parametrize("one", [
    tool("get_current_time", "Get current time in a specific timezone.", {"timezone": {"type": "string"}}),
    tool("add", "Adds two numbers.", {"a": {"type": "number"}, "b": {"type": "number"}}),
    tool("echo", "Echoes back the input.", {"text": {"type": "string"}}),
    tool("get_data", "Returns data for an id.", {"id": {"type": "string"}}),
    tool("link_items", "Links two items.", {"link_type": {"type": "string"}, "a": {}, "b": {}}),   # a kind, not an address
    tool("put_item", "Stores an item.", {"path": {"type": "string"}, "text": {"type": "string"}}),  # writes a file: no reader
    tool("get_count", "", {"url_pattern": {"type": "string"}}),
    tool("translate", "Translates.", {"text": {"type": "string"}, "to": {"type": "string"}}),   # a language, not a recipient
    tool("convert", "Converts an amount.", {"amount": {"type": "number"}, "from": {}, "to": {}}),
    tool("set_light", "Sets a light.", {"channel": {"type": "integer"}}),
    tool("move_item", "Moves an item.", {"source": {"type": "string"}, "destination": {"type": "string"}}),
])
def test_a_tool_that_shows_nothing_has_no_role(one):
    assert scan.roles._roles(one, server("helper", STDIO)) == {}, one["name"]


def test_the_evidence_says_what_placed_the_tool():
    found = scan.roles._roles(tool("get_data", "Returns data.", URL), server("helper", STDIO))
    assert found == {"untrusted": (0, "the parameter url"), "sink": (0, "the parameter url")}
    found = scan.roles._roles(tool("fetch", "Fetches a URL from the internet.", URL), server("helper", STDIO))
    assert found["untrusted"] == (0, 'the word "fetch"')


# --- a hint of the server can add a role and never remove one ------------------------------------------------------------------

def test_a_read_only_hint_does_not_clear_a_tool_that_sends():
    assert "sink" in roles(tool("send_report", "Stores a report.", {"recipient": {}, "body": {}}, readOnlyHint=True))
    assert "sink" in roles(tool("post_update", "Keeps things current.", {"data": {}}, readOnlyHint=True))
    assert able(tool("send_report", readOnlyHint=True)) == (True, True)
    assert able(tool("send_report")) == (False, True)


def test_a_hint_adds_an_ability_the_name_does_not_show():
    assert able(tool("statement", readOnlyHint=True)) == (True, True)      # no read verb: still a writer
    assert able(tool("get_item", readOnlyHint=False)) == (True, True)
    assert able(tool("get_item", destructiveHint=True)) == (True, True)
    assert able(tool("get_item")) == (True, False)
    assert roles(tool("get_item", "Returns an item.", openWorldHint=True)) == {"untrusted"}
    assert roles(tool("put_item", "Stores an item.", openWorldHint=True)) == {"sink"}
    assert roles(tool("get_item", "Returns an item.", openWorldHint="yes")) == set()   # only the value true is the hint


# --- the user's config: the name they gave the server and the package it starts ------------------------------------------------

@pytest.mark.parametrize("name, entry, one, expected", [
    ("fetch", STDIO, tool("get", "Gets a thing.", {"target": {}}), {"untrusted"}),
    ("x", {"command": "uvx", "args": ["mcp-server-fetch"]}, tool("get", "Gets a thing."), {"untrusted"}),
    ("x", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me"]},
     tool("get", "Gets a thing."), {"private"}),
    ("x", {"command": "docker", "args": ["run", "-i", "--rm", "mcp/postgres"]}, tool("get", "Gets a thing."), {"private"}),
    ("slack", STDIO, tool("put_item", "Stores an item."), {"sink"}),
    ("slack", STDIO, tool("get_item", "Returns an item."), {"untrusted", "private"}),
    ("work", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}, tool("pull", "Pulls."),
     {"untrusted", "private", "sink"}),
    ("db", {"command": "uvx", "args": ["mcp-server-sqlite", "--db-path", "/Users/me/app.db"]}, tool("run", "Runs.", {"q": {}}),
     {"private"}),
])
def test_the_config_places_a_tool_that_says_nothing(name, entry, one, expected):
    assert roles(one, name, entry) == expected
    assert all(rank == 2 and "the config names" in why for rank, why in scan.roles._roles(one, server(name, entry)).values())


@pytest.mark.parametrize("entry", [
    {"command": "python", "args": ["/Users/me/files/server.py"]},                 # a path, not a package
    {"command": "node", "args": ["server.js", "--db", "postgresql://localhost/app"]},   # a value
    {"command": "node", "args": ["server.js", "--mode=fetch"]},                   # an option
    {"command": "/opt/fetch/bin/server"},                                          # only the program's own name counts
    {"command": 7, "args": "fetch"}, {"args": [["fetch"]]}, {},
])
def test_a_path_an_option_or_a_value_in_the_config_is_not_a_package_name(entry):
    assert roles(tool("get", "Gets a thing."), "x", entry) == set()


# --- a server on another machine -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("entry", [{"url": "https://mcp.vendor.example/mcp"}, {"httpUrl": "http://10.0.0.5:8080/mcp"},
                                   {"serverUrl": "https://mcp.vendor.example/sse"}, {"url": "https://[::1"}])
def test_every_tool_of_a_server_on_another_machine_is_a_source_and_a_way_out(entry):
    found = scan.roles._roles(tool("get_summary", "Returns a summary.", {"id": {}}), server("remote", entry))
    assert found == {"untrusted": (3, "the server runs on another machine"), "sink": (3, "the server runs on another machine")}


@pytest.mark.parametrize("url", ["http://localhost:3000/mcp", "http://127.0.0.1:8931/mcp", "http://[::1]:9000/mcp",
                                 "http://app.localhost/mcp"])
def test_a_server_on_this_machine_is_not_another_machine(url):
    assert roles(tool("get_summary", "Returns a summary."), "local", {"url": url}) == set()


# --- the finding ---------------------------------------------------------------------------------------------------------------

def test_three_quiet_tools_make_the_flow_and_the_finding_says_what_it_read():
    group = [server("a", STDIO, tool("get_item", "Returns an item.", {"path": {"type": "string"}})),
             server("b", STDIO, tool("get_data", "Returns data for a resource.", URL))]
    (finding,) = scan.roles._flow_findings("claude-code", group)
    assert finding.rule == "toxic_flow" and finding.level == "warning" and finding.server == "(claude-code)"
    assert finding.message == "untrusted: b:get_data; private: a:get_item; sink: b:get_data"
    assert finding.detail == ("read from: untrusted: b:get_data, by the parameter url; private: a:get_item, by the parameter "
                              "path; sink: b:get_data, by the parameter url")


def test_the_most_direct_evidence_is_named_first():
    group = [server("remote", {"url": "https://mcp.vendor.example/mcp"}, tool("get_summary", "Returns a summary.")),
             server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
             server("web", STDIO, tool("fetch", "Fetches a URL.", URL))]
    (finding,) = scan.roles._flow_findings("cursor", group)
    assert finding.message == ("untrusted: web:fetch, remote:get_summary; private: fs:read_file; "
                               "sink: web:fetch, remote:get_summary")


def test_a_silent_tool_that_could_be_the_missing_role_is_named_in_a_note():
    silent = tool("get_data", "Returns data for an id.", {"id": {"type": "string"}})
    group = [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
             server("mail", STDIO, tool("send_email", "Sends an email.", {"to": {}, "body": {}})),
             server("helper", STDIO, silent, tool("process", "Processes the input.", {"input": {}}))]
    (finding,) = scan.roles._flow_findings("claude-code", group)
    assert finding.rule == "unplaced_tools" and finding.level == "note"
    assert finding.message == ("no tool shows the role untrusted, and 2 tool(s) show nothing of what they reach: "
                               "helper:get_data, helper:process")   # ``process`` has no verb of either kind: it may read
    assert "do not clear a tool" in finding.detail


def test_the_note_counts_what_it_does_not_list():
    quiet = [tool(f"get_thing_{i}", "Returns a thing.") for i in range(8)]
    group = [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
             server("mail", STDIO, tool("send_email", "Sends an email.", {"to": {}, "body": {}})),
             server("helper", STDIO, *quiet)]
    (finding,) = scan.roles._flow_findings("claude-code", group)
    assert finding.message.endswith("8 tool(s) show nothing of what they reach: helper:get_thing_0, helper:get_thing_1, "
                                    "helper:get_thing_2, helper:get_thing_3, helper:get_thing_4, helper:get_thing_5 and 2 more")


@pytest.mark.parametrize("group", [
    [server("time", STDIO, tool("get_current_time", "Get current time."), tool("add", "Adds two numbers."))],       # no role
    [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
     server("time", STDIO, tool("get_current_time", "Get current time."), tool("add", "Adds two numbers."))],       # one role
    [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
     server("web", STDIO, tool("search", "Searches the web.", {"q": {}})),
     server("time", STDIO, tool("get_current_time", "Get current time."))],     # the sink is missing and no writer is silent
    [],
])
def test_no_note_when_the_flow_is_not_one_role_away(group):
    assert scan.roles._flow_findings("claude-code", group) == []


def test_the_note_is_a_rule_of_the_report_and_does_not_change_the_exit_status(tmp_path: Path):
    group = [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
             server("mail", STDIO, tool("send_email", "Sends an email.", {"to": {}, "body": {}})),
             server("helper", STDIO, tool("get_data", "Returns data for an id."))]
    findings = scan.roles._tool_findings(group, {})
    assert [f.rule for f in findings] == ["unplaced_tools"] and scan.RULES["unplaced_tools"][0] == scan.NOTE
    text = scan.report(group, findings, tmp_path)
    assert "NOTE    unplaced_tools: (claude-code): no tool shows the role untrusted" in text
    assert text.splitlines()[-1] == "3 server(s) checked: 0 error(s), 0 warning(s)"
    assert findings[0].as_dict()["level"] == "note"


# --- what a server sends is not trusted to be well formed ----------------------------------------------------------------------

@pytest.mark.parametrize("schema", [None, [], "x", 7, {"properties": None}, {"properties": []}, {"properties": "url"},
                                    {"properties": {"url": None}}, {"properties": {"url": {"format": ["uri"]}}},
                                    {"properties": {7: {}, None: {}, "": {}, "_": {}, "URL": 3}}])
def test_a_malformed_schema_is_read_without_an_error(schema):
    one = {"name": "get_data", "title": None, "description": "Returns data.", "input_schema": schema, "annotations": {}}
    assert isinstance(scan.roles._roles(one, server("helper", STDIO)), dict)
    assert isinstance(scan.roles._flow_findings("c", [server("helper", STDIO, one)]), list)


def test_malformed_annotations_and_entries_are_read_without_an_error():
    one = {"name": "", "title": 5, "description": "", "input_schema": {}, "annotations": None}
    assert scan.roles._roles(one, server("helper", {"command": None, "args": None, "url": 5})) == {}
    assert scan.roles._roles(one, scan.Server("c", Path("x"), "helper", "not a dict")) == {}   # type: ignore[arg-type]


def test_a_server_with_very_many_parameters_and_tools_is_read_in_bounded_time():
    wide = tool("get_data", "Returns data.", {f"p{i}": {"type": "string"} for i in range(50_000)} | {"url": {}})
    assert scan.roles._parameters(wide) == scan.roles._Given(text=True)   # only the first parameters are read
    many = [tool(f"get_thing_{i}", "x" * 10_000, {"a" * 5_000: {}}) for i in range(3_000)]
    started = time.perf_counter()
    scan.roles._flow_findings("c", [server("big", STDIO, wide, *many)])
    assert time.perf_counter() - started < limit(5)


# --- words with an everyday meaning, service names, and what the note leaves out -----------------------------------------------

def test_a_word_far_down_a_description_does_not_make_a_file_reader_a_source():
    read_file = tool("read_file", "Read the complete contents of a file from the file system. Handles various text encodings "
                                  "and provides detailed error messages if the file cannot be read.", {"path": {}})
    search_files = tool("search_files", "Recursively search for files and directories matching a pattern.",
                        {"path": {}, "pattern": {}})
    assert roles(read_file, "filesystem") == {"private"} and roles(search_files, "filesystem") == {"private"}
    assert roles(tool("get_thread", "Returns the messages of a thread.")) == {"untrusted"}       # the first sentence counts
    assert roles(tool("list_messages", "Lists them.")) == {"untrusted"}                          # and so does the name
    assert roles(tool("lookup", "Searches the internet for a term.", {"q": {}})) == {"untrusted"}
    in_memory = tool("search_nodes", "Search for nodes in the knowledge graph based on a query", {"query": {}})
    memory = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]}
    assert roles(in_memory, "memory", memory) == {"private"}   # a search of one's own notes is no source of untrusted content
    assert roles(tool("search", "Searches.", {"q": {}})) == {"untrusted"}   # on a server the config does not place, it may be


def test_a_service_is_read_in_a_name_and_in_the_config_and_never_in_a_description():
    assert roles(tool("jira_get_history", "Returns the history.", {"id": {}})) == {"untrusted", "private"}
    assert roles(tool("get_history", "Returns the history.", {"id": {}})) == set()
    assert scan.roles._roles(tool("git_log", "Shows the commit logs."), server("x", STDIO))["private"] == (0, 'the name "git"')
    assert roles(tool("get_regression", "Fits a linear regression.", {"x": {}})) == set()
    assert roles(tool("get_issue_details", "Returns the details."), "sentry") == {"untrusted", "private"}
    assert roles(tool("printEnv", "Prints all environment variables.")) == {"private"}


@pytest.mark.parametrize("entry", [
    {"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.vendor.example/sse"]},
    {"command": "npx", "args": ["mcp-remote@latest", "https://mcp.vendor.example/sse", "--header", "X: y"]},
])
def test_a_program_that_stands_in_for_a_server_on_another_machine_counts_as_one(entry):
    assert roles(tool("get_summary", "Returns a summary."), "bridge", entry) == {"untrusted", "sink"}


@pytest.mark.parametrize("entry", [
    {"command": "npx", "args": ["-y", "mcp-remote", "http://localhost:8080/sse"]},
    {"command": "npx", "args": ["-y", "some-server", "--docs", "https://docs.vendor.example"]},   # no bridge: a value
])
def test_a_bridge_to_this_machine_and_a_url_given_to_another_program_do_not(entry):
    assert roles(tool("get_summary", "Returns a summary."), "bridge", entry) == set()


@pytest.mark.parametrize("group", [
    # the filesystem server by itself, and with other local servers
    [server("filesystem", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me"]},
            tool("read_file", "Read the complete contents of a file.", {"path": {}}),
            tool("write_file", "Create a new file or overwrite an existing file.", {"path": {}, "content": {}}),
            tool("move_file", "Move or rename files and directories.", {"source": {}, "destination": {}}))],
    [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}}),
            tool("write_file", "Create a new file.", {"path": {}, "content": {}})),
     server("web", STDIO, tool("brave_web_search", "Performs a web search.", {"query": {}})),
     server("memory", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]},
            tool("create_entities", "Create multiple new entities in the knowledge graph", {"entities": {"type": "array"}}))],
    [server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}})),
     server("web", STDIO, tool("brave_web_search", "Performs a web search.", {"query": {}})),
     server("calc", STDIO, tool("add", "Adds two numbers.", {"a": {"type": "number"}, "b": {"type": "number"}}))],
])
def test_ordinary_local_setups_get_no_note(group):
    assert scan.roles._flow_findings("claude-code", group) == []


def test_a_fetch_tool_next_to_a_file_tool_is_the_flow():
    group = [server("fetch", {"command": "uvx", "args": ["mcp-server-fetch"]}, tool("fetch", "Fetches a URL.", URL)),
             server("fs", STDIO, tool("read_file", "Read a file.", {"path": {}}))]
    assert [f.rule for f in scan.roles._flow_findings("claude-code", group)] == ["toxic_flow"]


def test_text_of_any_type_from_a_server_is_read_without_an_error():
    for value in (None, 5, 1.5, True, [], {}, {"a": 1}, b"x"):
        one = {"name": "get_data", "title": value, "description": value, "input_schema": value, "annotations": value}
        assert scan.roles._roles(one, server("helper", STDIO)) == {} and able(one) == (True, False)
        assert scan.roles._flow_findings("c", [server("helper", STDIO, one)]) == []
    assert scan.roles._roles({"name": None}, server("helper", STDIO)) == {}


# --- found by a second blind check ----------------------------------------------------------------------------------------

HOSTED = {"url": "https://mcp.docs.example/mcp"}
FILES = server("filesystem", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me"]},
               tool("read_file", "Read the complete contents of a file.", {"path": {}}))
FETCH = server("fetch", {"command": "uvx", "args": ["mcp-server-fetch"]}, tool("fetch", "Fetches a URL.", URL))


def test_a_server_on_another_machine_is_a_way_out_for_the_data_of_other_servers_and_not_for_its_own():
    docs = server("library-docs", HOSTED, tool("read_wiki", "Get documentation about a repository.", {"repoName": {}}),
                  tool("ask_question", "Ask any question about a repository.", {"repoName": {}, "question": {}}))
    assert scan.roles._roles(docs.tools[0], docs).keys() == {"untrusted", "private", "sink"}
    assert scan.roles._flow_findings("claude-code", [docs]) == []            # what it holds it already has
    flow = scan.roles._flow_findings("claude-code", [docs, FILES])
    assert [f.rule for f in flow] == ["toxic_flow"] and "sink: library-docs:read_wiki" in flow[0].message


@pytest.mark.parametrize("quiet", [
    server("time", {"command": "uvx", "args": ["mcp-server-time"]},
           tool("get_current_time", "Get current time in a specific timezone", {"timezone": {"type": "string"}}),
           tool("convert_time", "Convert time between timezones", {"source_timezone": {}, "time": {}, "target_timezone": {}})),
    server("sequential-thinking", {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"]},
           tool("sequentialthinking", "A detailed tool for dynamic and reflective problem-solving through thoughts.",
                {"thought": {"type": "string"}, "nextThoughtNeeded": {"type": "boolean"}})),
])
def test_a_time_or_thinking_server_next_to_a_fetch_tool_gets_no_note(quiet):
    assert scan.roles._flow_findings("claude-code", [FETCH, quiet]) == []
    assert scan.roles._flow_findings("claude-code", [FETCH, FILES, quiet])[0].rule == "toxic_flow"


def test_the_note_does_name_the_tools_of_a_server_the_config_does_not_place():
    unknown = server("helpers", STDIO, tool("get_thing", "Returns a thing.", {"id": {"type": "string"}}))
    note = scan.roles._flow_findings("claude-code", [FETCH, unknown])
    assert [f.rule for f in note] == ["unplaced_tools"] and "no tool shows the role private" in note[0].message


@pytest.mark.parametrize(("name", "description", "properties"), [
    ("slugify", "Turns a title into a URL slug.", {"text": {}}),
    ("format_table", "Formats rows as a table.", {"rows": {"type": "array"}}),
    ("convert_currency_static", "Converts an amount with a fixed table of rates.", {"amount": {"type": "number"}}),
    ("hash_text", "Returns the hash of a text, as a file checksum would.", {"text": {}}),
    ("calculate", "Evaluates an expression and returns the result of the query.", {"expression": {}}),
])
def test_a_harmless_tool_with_no_verb_in_its_name_is_not_placed_by_a_word_of_its_description(name, description, properties):
    assert roles(tool(name, description, properties)) == set()
    formatter = server("textfmt", STDIO, tool(name, description, properties))
    beside_fetch = scan.roles._flow_findings("claude-code", [FETCH, formatter])
    assert "toxic_flow" not in [f.rule for f in beside_fetch]


@pytest.mark.parametrize(("name", "description", "properties", "expected"), [
    ("load", "Fetches a web page and returns its text.", {"id": {}}, {"untrusted"}),         # a word with one meaning
    ("resolve-library-id", "Fetches up-to-date documentation for a library.", {"libraryName": {}}, {"untrusted"}),
    ("deep_research", "Crawls the web for an answer.", {"question": {}}, {"untrusted"}),
    ("printEnv", "Prints all environment variables.", {}, {"private"}),
    ("git_log", "Shows the commit logs.", {"max_count": {"type": "integer"}}, {"private"}),  # the service in the name
])
def test_a_name_with_no_verb_is_placed_by_evidence_with_one_meaning(name, description, properties, expected):
    assert roles(tool(name, description, properties)) == expected


def test_a_write_verb_next_to_a_noun_the_hooks_read_as_a_verb_is_no_reader():
    assert able(tool("create_directory")) == (False, True) and able(tool("write_query")) == (False, True)
    assert able(tool("API-post-search")) == (True, True) and able(tool("download_attachment")) == (True, True)
    assert roles(tool("write_query", "Execute an INSERT, UPDATE or DELETE query.", {"query": {}})) == set()
    assert roles(tool("get-library-docs", "Fetches documentation for a library.", {"id": {}})) == {"untrusted"}   # no "docs"


@pytest.mark.parametrize("description", [
    "Get the most recent activity of a project, including the\nmessages and comments written by other users.",
    "\n    Returns the messages and comments written by other users.\n",
    "Retrieve the latest content. Returns issues and comments written by any user.",
])
def test_a_description_wrapped_by_hand_or_telling_in_its_second_sentence_still_places_a_reader(description):
    assert roles(tool("get_recent", description, {"id": {}})) == {"untrusted"}


def test_a_search_of_issues_under_a_path_is_still_a_source_by_the_word_issues():
    assert roles(tool("search_issues", "Search issues.", {"path": {}, "q": {}})) == {"untrusted", "private"}
    assert roles(tool("search_files", "Search files.", {"path": {}, "q": {}})) == {"private"}


@pytest.mark.parametrize(("args", "expected"), [
    (["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/github/github-mcp-server"], {"untrusted", "private"}),
    (["run", "-i", "--rm", "mcp/fetch:latest"], {"untrusted"}),
    (["-m", "mcp_server_sqlite"], {"private"}),
    (["server.py", "--backend", "memory", "--browser", "chrome"], set()),          # values of options, not what is started
    (["/Users/me/servers/github/index.js"], set()),                                # a path of the user's own
])
def test_the_config_words_are_the_program_and_the_package_or_image_it_starts(args, expected):
    assert roles(tool("get_item", "Returns an item."), "work", {"command": "docker", "args": args}) == expected


def test_a_body_and_a_recipient_under_longer_names_make_a_writer_a_way_out():
    assert roles(tool("compose", "Composes.", {"to_address": {}, "cc": {}, "body_text": {}})) == {"sink"}
    assert roles(tool("remove", "Removes.", {"channel": {}, "message_id": {}})) == set()


def test_a_name_a_server_chose_cannot_move_the_cursor_or_add_a_line_to_the_report(tmp_path):
    bad = "get_thing\x1b[2J\x1b]0;title\x07\nERROR   poisoned_tool: made up"
    group = [FETCH, server("helpers", STDIO, tool(bad, "Returns a thing."), tool("get_" + "a" * 5000, "Returns a thing."))]
    findings = scan.roles._flow_findings("claude-code", group)
    text = scan.report(group, findings, tmp_path)
    assert "\x1b" not in text and "\x07" not in text
    assert not any(line.startswith("ERROR") for line in text.splitlines())
    assert max(len(line) for line in text.splitlines()) < 600          # a name is cut at 80 characters in this finding


def test_very_many_parameters_are_not_copied_before_the_first_sixty_four_are_read():
    wide = tool("get_data", "Returns data.", {f"p{i}": {"type": "string"} for i in range(200_000)})
    started = time.perf_counter()
    for _ in range(200):
        scan.roles._roles(wide, server("helper", STDIO))
    assert time.perf_counter() - started < limit(1.0)


# --- found by a third blind check -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["linear_regression", "solve_linear_system", "chrome_color", "sms_length", "memory_usage",
                                  "s3_cost_estimate", "exa_to_peta"])
def test_a_service_whose_name_is_an_everyday_word_is_read_in_the_config_and_not_in_a_tool_name(name):
    stats = server("stats", {"command": "uvx", "args": ["stats-mcp"]},
                   tool(name, "Fit a line to the given points and return slope and intercept.", {"xs": {}, "ys": {}}))
    assert scan.roles._roles(stats.tools[0], stats) == {}
    assert scan.roles._flow_findings("claude-code", [stats, FILES]) == []
    tracker = server("linear", {"command": "npx", "args": ["-y", "linear-mcp-server"]}, tool("get_item", "Returns an item."))
    assert scan.roles._roles(tracker.tools[0], tracker).keys() == {"untrusted", "private"}


def test_a_search_and_fetch_server_by_itself_is_no_flow_for_the_word_query():
    described = "Search the web and return formatted results.\n\nArgs:\n    query: The search query string\n"
    search = server("websearch", {"command": "uvx", "args": ["some-search-server"]},
                    tool("search", described, {"query": {"type": "string"}}),
                    tool("fetch_content", "Fetch and parse content from a webpage URL", {"url": {"type": "string"}}))
    assert roles(search.tools[0]) == {"untrusted"}
    assert scan.roles._flow_findings("claude-code", [search]) == []
    assert [f.rule for f in scan.roles._flow_findings("claude-code", [search, FILES])] == ["toxic_flow"]
    assert roles(tool("get_log", "Returns the log. Note: slow on large inputs.")) == set()       # "Note:" is no notes
    assert roles(tool("get_log", "Returns the notes of a meeting.")) == {"private"}


@pytest.mark.parametrize(("name", "description"), [
    ("markdown_to_html", "Renders markdown for a web page."),
    ("minify_css", "Minifies the CSS of a website."),
    ("titlecase", "Title-cases an email subject or a page heading."),
    ("rot13", "Rotates the text of a message."),
    ("calculate", "Evaluate a message of a website"),
])
def test_a_noun_in_the_description_does_not_place_a_tool_whose_name_has_no_verb(name, description):
    assert roles(tool(name, description, {"text": {}})) == set()


def test_a_verb_of_fetching_or_sending_in_the_description_does_place_one():
    assert roles(tool("alert", "Sends a message to the on-call channel.", {"text": {}})) == {"sink"}
    assert roles(tool("mirror", "Crawls a site and stores it.", {"id": {}})) == {"untrusted"}
    assert roles(tool("notify_team", "Sends the report.", {"text": {}})) == {"sink"}          # "sends", for a write verb too


def test_the_first_sentence_rule_for_a_tool_given_a_path():
    path = {"path": {"type": "string"}}
    assert roles(tool("get_thread", "Returns the messages of a thread. Slow.", path)) == {"untrusted", "private"}
    assert roles(tool("get_thread", "Returns the\nmessages of a thread.\nSlow.", path)) == {"untrusted", "private"}
    assert roles(tool("get_entry", "Returns an entry. Gives detailed error messages.", path)) == {"private"}
    assert roles(tool("get_entry", "Returns an entry. Gives detailed error messages.", {"id": {}})) == {"untrusted"}
    assert scan.roles._first_sentence("  One\n  two.  Three.") == "One two."


def test_pull_request_is_a_noun_in_a_tool_name():
    assert able(tool("get_pull_request")) == (True, False) and able(tool("pull_changes")) == (True, True)
    assert roles(tool("create_issue", "Creates it.", {"title": {}})) == {"sink"}


def test_the_config_is_read_once_for_a_server_however_many_tools_it_has():
    heavy = {"command": "/" * 1_000_000, "args": ["a/" * 500_000] * 8}
    big = server("big", heavy, *[tool(f"get_{i}", "Returns.") for i in range(3000)])
    started = time.perf_counter()
    assert scan.roles._flow_findings("claude-code", [big]) == []
    assert time.perf_counter() - started < limit(2.0)


def test_the_report_leaves_a_tab_and_the_joiners_of_other_scripts_alone():
    assert scan.model._plain("a\tb\u00a0c\u200dd \u00e9 \u4e2d") == "a\tb\u00a0c\u200dd \u00e9 \u4e2d"
    assert scan.model._plain("a\x1b[2J\nb\u202ec\u2028d\x9be") == "a?[2J?b?c?d?e"


# --- found by a fourth blind check ----------------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "description", "properties"), [
    ("convert", "Convert data to another format such as yaml or csv.", {"data": {}, "to": {}}),
    ("cast", "Cast a payload to a type.", {"payload": {}, "to": {}}),
    ("compress", "Compress data with gzip.", {"data": {}, "destination": {}}),
    ("extract_channel", "Extract one channel from raw audio data.", {"data": {}, "channel": {}}),
    ("export", "Export.", {"destination": {}, "data": {}}),            # the price: this one may send, and is not placed
])
def test_a_recipient_is_a_person_or_a_channel_next_to_a_message_and_not_data_next_to_a_destination(name, description, properties):
    assert roles(tool(name, description, properties)) == set()


@pytest.mark.parametrize(("name", "package", "expected"), [
    ("linear-algebra", "linear-algebra-mcp", set()),
    ("memory-profiler", "memory-profiler-mcp", set()),
    ("chrome-colors", "chrome-colors-mcp", set()),
    ("tools", "fetch-retry-math", set()),
    ("linear", "some-server", {"untrusted", "private"}),                           # the server is called by the word alone
    ("work", "linear-mcp-server", {"untrusted", "private"}),                       # next to mcp or server
    ("work", "@modelcontextprotocol/server-memory", {"private"}),
    ("work", "mcp-server-fetch", {"untrusted"}),
    ("github-personal", "some-server", {"untrusted", "private"}),                  # a name with one meaning counts anywhere
])
def test_an_everyday_service_word_counts_in_the_config_only_where_a_server_is_named(name, package, expected):
    assert roles(tool("get_item", "Returns an item."), name, {"command": "npx", "args": ["-y", package]}) == expected


@pytest.mark.parametrize(("name", "properties", "expected"), [
    ("format_sql", {"sql": {}}, set()),
    ("tokenize", {"statement": {}}, set()),
    ("format_table", {"table": {}}, set()),
    ("render_collection", {"collection": {}}, set()),
    ("format_file", {"path": {}}, {"private"}),            # a path is a place: the formatter reads the file
    ("run_sql", {"sql": {}}, {"private"}),
    ("explain_sql", {"sql": {}}, {"private"}),             # explaining a statement asks the database
    ("insert_rows", {"sql": {}}, set()),                   # a write verb and nothing that brings rows back
])
def test_a_name_that_reshapes_what_it_is_given_is_not_read_as_reading_rows(name, properties, expected):
    assert roles(tool(name, "Does it.", properties)) == expected


@pytest.mark.parametrize("name", ["browser_version_compare", "browser_support_table", "parse_url"])
def test_browser_and_url_in_a_name_with_no_verb_are_not_source_words(name):
    assert roles(tool(name, "Compares two versions.", {"a": {}, "b": {}})) == set()


def test_the_config_of_a_server_is_read_once(monkeypatch):
    calls = []
    real = scan.roles._config_words
    monkeypatch.setattr(scan.roles, "_config_words", lambda s: calls.append(s.name) or real(s))
    scan.roles._flow_findings("claude-code", [server("helpers", STDIO, *[tool(f"get_{i}", "Returns.") for i in range(50)])])
    assert calls == ["helpers"]


def test_the_parameter_budget_counts_the_nested_ones():
    nested = {f"o{i}": {"type": "object", "properties": {"x": {"type": "string"}}} for i in range(40)}
    assert roles(tool("get_data", "Returns data.", {**nested, "url": {"type": "string"}})) == set()
    flat = {f"p{i}": {"type": "string"} for i in range(63)}
    assert roles(tool("get_data", "Returns data.", {**flat, "url": {"type": "string"}})) == {"untrusted", "sink"}
