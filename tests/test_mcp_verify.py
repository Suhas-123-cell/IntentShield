from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from intentshield import mcp_verify
from intentshield.mcp_verify import main, verify_mcp


def _write_config(tmp_path: Path, **overrides: object) -> Path:
    config: dict[str, Any] = {
        "upstream": {
            "server_id": "demo",
            "transport": "stdio",
            "command": sys.executable,
            "args": ["-m", "intentshield.demo_mcp_server"],
        },
        "database_path": str(tmp_path / "verify.db"),
        "allowed_tools": ["demo:*"],
        "prohibited_tools": [],
        "read_only_tools": ["demo:read_note", "demo:execution_stats"],
        "destination_fields": {},
    }
    config.update(overrides)
    upstreams = config.get("upstreams") or [config.get("upstream")]
    server_ids = [item["server_id"] for item in upstreams if isinstance(item, dict)]
    config["grounding_terms_by_tool"] = {
        f"{server_id}:{tool}": terms
        for server_id in server_ids
        for tool, terms in {
            "read_note": ["note", "welcome"],
            "append_note": ["note", "line", "welcome"],
            "execution_stats": ["execution", "stats"],
        }.items()
    }
    path = tmp_path / "proxy.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def _upstream(server_id: str) -> dict[str, object]:
    return {
        "server_id": server_id,
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "intentshield.demo_mcp_server"],
    }


def test_verifier_uses_real_client_and_reports_complete_policy(tmp_path: Path) -> None:
    report = asyncio.run(verify_mcp(_write_config(tmp_path)))

    assert report["status"] == "PASS"
    assert report["summary"] == {
        "passed": 13,
        "failed": 0,
        "warnings": 0,
        "guarded_tools_discovered": 3,
    }
    assert report["artifacts"]["downstream_tools"] == [
        "intentshield_call",
        "intentshield_create_run",
        "intentshield_get_approval",
        "intentshield_get_run",
        "intentshield_list_tools",
    ]
    assert report["artifacts"]["verification_mode"] == "in_process_preflight"
    assert report["artifacts"]["upstreams"] == [
        {"server_id": "demo", "transport": "stdio"}
    ]
    assert [item["name"] for item in report["artifacts"]["guarded_catalog"]] == [
        "demo:append_note",
        "demo:execution_stats",
        "demo:read_note",
    ]
    non_executing = next(
        check for check in report["checks"] if check["id"] == "non_executing_verification"
    )
    assert non_executing["status"] == "PASS"
    assert non_executing["details"]["invoked_gateway_tools"] == [
        "intentshield_list_tools",
        "intentshield_create_run",
        "intentshield_call",
        "intentshield_create_run",
        "intentshield_call",
    ]
    behavior = {check["id"]: check for check in report["checks"]}
    assert behavior["blocked_call_zero_execution"]["status"] == "PASS"
    assert behavior["mutation_review_zero_execution"]["status"] == "PASS"
    assert behavior["mutation_review_zero_execution"]["details"]["approval_created"] is False
    assert behavior["credential_indirection"]["status"] == "PASS"
    assert behavior["resource_policy"]["status"] == "PASS"


def test_verifier_fails_closed_for_incomplete_policy(tmp_path: Path) -> None:
    report = asyncio.run(
        verify_mcp(
            _write_config(
                tmp_path,
                allowed_tools=["demo:read_note", "demo:missing_*"],
                read_only_tools=["demo:read_note", "demo:also_missing"],
            )
        )
    )

    assert report["status"] == "FAIL"
    by_id = {check["id"]: check for check in report["checks"]}
    assert by_id["allowed_policy_coverage"]["status"] == "FAIL"
    assert by_id["allowed_policy_coverage"]["details"]["unmatched_patterns"] == [
        "demo:missing_*"
    ]
    assert by_id["policy_partition"]["details"]["uncovered_tools"] == [
        "demo:append_note",
        "demo:execution_stats",
    ]
    assert by_id["read_only_policy"]["status"] == "FAIL"


def test_verifier_reports_multiple_upstreams_and_qualified_destination_rules(
    tmp_path: Path,
) -> None:
    path = _write_config(
        tmp_path,
        upstream=None,
        upstreams=[_upstream("alpha"), _upstream("beta")],
        allowed_tools=["alpha:*", "beta:*"],
        read_only_tools=[
            "alpha:read_note",
            "alpha:execution_stats",
            "beta:read_note",
            "beta:execution_stats",
        ],
        destination_fields={"alpha:append_note": "text"},
        allowed_destinations_by_tool={"alpha:append_note": ["safe-*"]},
    )

    report = asyncio.run(verify_mcp(path))

    assert report["status"] == "PASS"
    assert report["artifacts"]["upstreams"] == [
        {"server_id": "alpha", "transport": "stdio"},
        {"server_id": "beta", "transport": "stdio"},
    ]
    destination = next(
        check for check in report["checks"] if check["id"] == "destination_policy"
    )
    assert destination["status"] == "PASS"
    assert destination["details"]["bindings"] == [
        {"tool": "alpha:append_note", "field": "text"}
    ]


def test_main_emits_deterministic_json_and_nonzero_on_failure(
    tmp_path: Path, capsys
) -> None:
    missing = tmp_path / "missing.json"

    first_exit_code = main(["--config", str(missing)])
    first_output = capsys.readouterr().out
    second_exit_code = main(["--config", str(missing)])
    second_output = capsys.readouterr().out

    assert first_exit_code == second_exit_code == 1
    assert first_output == second_output
    report = json.loads(first_output)
    assert report["status"] == "FAIL"
    assert report["checks"][0]["id"] == "verification_runtime"


def test_failure_report_never_echoes_configured_secret(tmp_path: Path, capsys) -> None:
    canary = "super-secret-api-key-canary"
    path = _write_config(
        tmp_path,
        upstream={
            **_upstream("demo"),
            "headers": {"authorization": canary},
        },
    )

    exit_code = main(["--config", str(path)])
    output = capsys.readouterr().out

    assert exit_code == 1
    assert canary not in output
    assert json.loads(output)["status"] == "FAIL"


def test_stdio_wire_mode_launches_real_downstream_subprocess(tmp_path: Path, monkeypatch) -> None:
    # The child is a real process: exported (empty) tokens keep a developer's checkout .env from supplying them,
    # which the gateway refuses to start on.
    monkeypatch.setenv("INTENTSHIELD_CONTROL_TOKEN", "")
    monkeypatch.setenv("INTENTSHIELD_AGENT_TOKEN", "")
    report = asyncio.run(
        verify_mcp(_write_config(tmp_path), verification_mode="stdio_wire")
    )

    assert report["status"] == "PASS"
    assert report["artifacts"]["verification_mode"] == "stdio_wire"


def test_demo_flag_needs_no_config_file_or_path(monkeypatch, capsys):
    """``--demo`` writes a config that launches the bundled server with this interpreter, and removes it afterwards."""
    from intentshield import mcp_verify

    seen: dict[str, Any] = {}
    real = mcp_verify.demo_config

    def spy(directory: Path) -> Path:
        path = real(directory)
        seen["directory"], seen["config"] = directory, json.loads(path.read_text(encoding="utf-8"))
        return path

    monkeypatch.setattr(mcp_verify, "demo_config", spy)
    monkeypatch.setenv("PATH", "")
    assert main(["--demo"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "PASS" and len(report["checks"]) == 13
    written = seen["config"]
    assert written["upstreams"][0]["command"] == sys.executable
    assert written["database_path"] == str(seen["directory"] / "intentshield-demo.db")
    assert not seen["directory"].exists()  # nothing of the demo is left behind


def test_summary_prints_one_line_for_a_pass_and_a_line_for_each_check_that_failed(monkeypatch, capsys):
    from intentshield import mcp_verify

    monkeypatch.setenv("PATH", "")
    assert main(["--demo", "--summary"]) == 0
    assert capsys.readouterr().out == "PASS 13/13 checks\n"
    report = {"status": "FAIL", "checks": [{"id": "a", "status": "PASS"}, {"id": "b", "status": "FAIL", "message": "no tools"}]}
    assert mcp_verify._summary(report) == "FAIL 1/2 checks\n  FAIL b: no tools"


def test_a_failed_run_says_on_stderr_which_kind_of_failure_it_was_without_quoting_it(monkeypatch, capsys):
    from intentshield import mcp_verify

    async def broken(*args, **kwargs):
        raise ExceptionGroup("group", [RuntimeError("sk-live-0123456789abcdef in a message")])

    monkeypatch.setattr(mcp_verify, "verify_mcp", broken)
    monkeypatch.setattr(mcp_verify, "_child_stderr_tail", lambda path: "intentshield: the child said why")
    assert main(["--demo", "--stdio"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["status"] == "FAIL"
    assert "FAIL: ExceptionGroup > RuntimeError" in captured.err
    assert "the child said why" in captured.err
    assert "sk-live" not in captured.err and "sk-live" not in captured.out


def test_a_proxy_that_cannot_start_shows_its_own_message_on_stderr(tmp_path: Path, capsys):
    config = json.loads(_write_config(tmp_path).read_text(encoding="utf-8"))
    config["upstream"]["command"] = str(tmp_path / "no-such-server")
    path = tmp_path / "broken.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    assert main(["--config", str(path), "--stdio"]) == 1
    err = capsys.readouterr().err
    assert "FAIL:" in err and "does not exist" in err


def test_a_clients_mcp_file_given_to_config_is_told_what_to_pass_and_how_to_check_a_wrapped_server(tmp_path, capsys) -> None:
    client = tmp_path / ".mcp.json"
    client.write_text(json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "some-server"]}}}), encoding="utf-8")
    assert main(["--config", str(client), "--summary"]) == 1
    captured = capsys.readouterr()
    assert "FAIL: ValidationError" in captured.err
    err = " ".join(captured.err.split())
    assert "not a proxy config" in err and "client's MCP file" in err
    assert "configs/mcp-proxy.demo.json" in err and "--demo" in err and "intentshield doctor --connect" in err
    assert "~/.intentshield/proxies/" not in err, "the file wrap writes is not what --config takes"
    assert "FAIL 0/1 checks" in captured.out


def _wrap_written(tmp_path: Path) -> Path:
    """The config ``intentshield wrap`` writes for a stdio server, by wrap's own function."""
    from intentshield.install import wrapping

    server = {"command": sys.executable, "args": ["-m", "intentshield.demo_mcp_server"]}
    path = tmp_path / "wrapped.json"
    path.write_text(json.dumps(wrapping.proxy_config("demo", server, tmp_path / "proxies")), encoding="utf-8")
    return path


def test_the_policy_checks_are_not_applicable_to_a_config_wrap_wrote(tmp_path: Path) -> None:
    path = _wrap_written(tmp_path)
    assert mcp_verify.written_by_wrap(path)
    report = asyncio.run(verify_mcp(path))
    by_id = {c["id"]: c["status"] for c in report["checks"]}
    assert {by_id[i] for i in mcp_verify._POLICY_CHECK_IDS} == {"N/A"}
    assert report["status"] == "PASS" and report["summary"]["failed"] == 0
    assert report["summary"]["not_applicable"] == 6 and report["summary"]["passed"] == 7
    assert "doctor --connect" in report["next_actions"][0]


def test_the_summary_of_a_wrapped_config_says_which_checks_do_not_apply(tmp_path: Path, capsys) -> None:
    assert main(["--config", str(_wrap_written(tmp_path)), "--summary"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("PASS 7/7 checks, 6 not applicable")
    assert "N/A allowed_policy_coverage" in out and "has no tool policy" in out and "FAIL" not in out


def test_a_gateway_config_is_not_taken_for_one_wrap_wrote(tmp_path: Path) -> None:
    assert not mcp_verify.written_by_wrap(_write_config(tmp_path))          # it has a policy
    assert not mcp_verify.written_by_wrap(tmp_path / "missing.json")
    wrapped = json.loads(_wrap_written(tmp_path).read_text(encoding="utf-8"))
    for change in ({"allowed_tools": ["demo:*"]}, {"prohibited_tools": []}):
        other = tmp_path / "other.json"
        other.write_text(json.dumps({**wrapped, **change}), encoding="utf-8")
        assert not mcp_verify.written_by_wrap(other)
    del wrapped["tool_catalog_dir"]
    other.write_text(json.dumps(wrapped), encoding="utf-8")
    assert not mcp_verify.written_by_wrap(other)


def test_a_gateway_config_keeps_its_summary_with_no_not_applicable_key(tmp_path: Path) -> None:
    report = asyncio.run(verify_mcp(_write_config(tmp_path)))
    assert "not_applicable" not in report["summary"] and all(c["status"] != "N/A" for c in report["checks"])


def test_other_failures_do_not_get_the_proxy_config_hint(tmp_path: Path, capsys) -> None:
    assert main(["--config", str(tmp_path / "missing.json")]) == 1
    assert "not a proxy config" not in capsys.readouterr().err
