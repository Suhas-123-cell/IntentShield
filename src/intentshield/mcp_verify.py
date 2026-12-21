"""Non-executing verification of an IntentShield MCP proxy configuration.

The verifier uses the official high-level MCP client against the actual
IntentShield server object. It exercises gateway policy operations while
requiring ``executed=false`` for every canary; no guarded upstream tool is run.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

from dotenv import load_dotenv
from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment

from .envfile import load_environment
from .mcp_proxy import MCPProxyConfig, SchemaTooCostly, schema_errors
from .mcp_server import create_proxy_mcp_server
from .mcp_upstream import _credential_shaped_name

_GATEWAY_TOOLS = {
    "intentshield_call",
    "intentshield_create_run",
    "intentshield_get_approval",
    "intentshield_get_run",
    "intentshield_list_tools",
}

_VERIFICATION_MODES = {"in_process_preflight", "stdio_wire", "streamable_http_wire"}


def _check(
    check_id: str,
    passed: bool,
    message: str,
    *,
    details: dict[str, Any] | None = None,
    severity: str = "error",
) -> dict[str, Any]:
    status = "PASS" if passed else ("WARN" if severity == "warning" else "FAIL")
    result: dict[str, Any] = {
        "id": check_id,
        "status": status,
        "message": message,
    }
    if details:
        result["details"] = details
    return result


def _matched_patterns(
    config: MCPProxyConfig, patterns: list[str], tool_names: list[str]
) -> tuple[list[str], list[str]]:
    matched: list[str] = []
    unmatched: list[str] = []
    for pattern in sorted(patterns):
        target = matched if any(config._matches(name, [pattern]) for name in tool_names) else unmatched
        target.append(pattern)
    return matched, unmatched


def _bindings(
    fields: dict[str, str], catalog: list[dict[str, Any]]
) -> tuple[list[dict[str, str]], list[str], list[dict[str, str]]]:
    """Resolve per-tool destination or resource mappings against discovered schemas, as the
    proxy runtime does."""
    resolved: list[dict[str, str]] = []
    unmatched: set[str] = set(fields)
    invalid_fields: list[dict[str, str]] = []

    for tool in catalog:
        qualified = str(tool["name"])
        # The runtime intentionally accepts only qualified keys. An unqualified
        # rule could silently apply to the same raw name on the wrong upstream server.
        if qualified not in fields:
            continue
        unmatched.discard(qualified)
        field = fields[qualified]
        schema = tool.get("schema", {})
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if (
            not isinstance(properties, dict)
            or field not in properties
            or not isinstance(required, list)
            or field not in required
        ):
            invalid_fields.append({"tool": qualified, "field": field})
        else:
            resolved.append({"tool": qualified, "field": field})

    return (
        sorted(resolved, key=lambda item: (item["tool"], item["field"])),
        sorted(unmatched),
        sorted(invalid_fields, key=lambda item: (item["tool"], item["field"])),
    )


def _empty_patterns(patterns_by_tool: dict[str, list[str]]) -> list[dict[str, str]]:
    return sorted(
        [
            {"tool": tool_name, "pattern": pattern}
            for tool_name, patterns in patterns_by_tool.items()
            for pattern in patterns
            if not pattern.strip()
        ],
        key=lambda item: (item["tool"], item["pattern"]),
    )


def _credential_policy_check(config: MCPProxyConfig) -> dict[str, Any]:
    """Require credential-shaped values to use environment indirection."""
    literal_bindings: list[dict[str, str]] = []
    for upstream in config.upstream_configs:
        for name in upstream.headers:
            if _credential_shaped_name(name):
                literal_bindings.append(
                    {"server_id": upstream.server_id, "binding": f"header:{name}"}
                )
        for name in upstream.env or {}:
            if _credential_shaped_name(name):
                literal_bindings.append(
                    {"server_id": upstream.server_id, "binding": f"env:{name}"}
                )
    literal_bindings.sort(key=lambda item: (item["server_id"], item["binding"]))
    return _check(
        "credential_indirection",
        not literal_bindings,
        "Credential-shaped bindings use environment-variable indirection."
        if not literal_bindings
        else "Move literal credential bindings to env_from_env or headers_from_env.",
        details={"literal_credential_bindings": literal_bindings},
    )


def _policy_checks(
    config: MCPProxyConfig, catalog: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    names = sorted(str(tool["name"]) for tool in catalog)
    allowed = sorted(name for name in names if config.is_allowed(name))
    prohibited = sorted(name for name in names if config.is_prohibited(name))
    uncovered = sorted(set(names) - set(allowed) - set(prohibited))
    conflicts = sorted(set(allowed) & set(prohibited))

    allowed_matched, allowed_unmatched = _matched_patterns(config, config.allowed_tools, names)
    prohibited_matched, prohibited_unmatched = _matched_patterns(
        config, config.prohibited_tools, names
    )
    read_only_matched, read_only_unmatched = _matched_patterns(
        config, config.read_only_tools, names
    )
    read_only = sorted(name for name in names if config.is_read_only(name))
    unsafe_read_only = sorted(
        name for name in read_only if name not in allowed or name in prohibited
    )

    resolved_destinations, unmatched_destination_tools, invalid_destination_fields = (
        _bindings(config.destination_fields, catalog)
    )
    destination_patterns = {
        tool_name: sorted(patterns)
        for tool_name, patterns in sorted(config.allowed_destinations_by_tool.items())
    }
    empty_destination_patterns = _empty_patterns(destination_patterns)
    destination_errors: list[str] = []
    if unmatched_destination_tools:
        destination_errors.append("destination mapping references an undiscovered tool")
    if invalid_destination_fields:
        destination_errors.append(
            "destination mapping references a missing or optional schema property"
        )
    resolved_names = {item["tool"] for item in resolved_destinations}
    pattern_names = set(destination_patterns)
    if resolved_names != pattern_names:
        destination_errors.append(
            "destination fields and per-tool destination patterns are not equally bound"
        )
    if empty_destination_patterns:
        destination_errors.append("allowed_destinations contains an empty pattern")

    resolved_resources, unmatched_resource_tools, invalid_resource_fields = (
        _bindings(config.resource_fields, catalog)
    )
    resource_patterns = {
        tool_name: sorted(patterns)
        for tool_name, patterns in sorted(config.allowed_resources_by_tool.items())
    }
    empty_resource_patterns = _empty_patterns(resource_patterns)
    resource_errors: list[str] = []
    if unmatched_resource_tools:
        resource_errors.append("resource mapping references an undiscovered tool")
    if invalid_resource_fields:
        resource_errors.append(
            "resource mapping references a missing or optional schema property"
        )
    resolved_resource_names = {item["tool"] for item in resolved_resources}
    if resolved_resource_names != set(resource_patterns):
        resource_errors.append(
            "resource fields and per-tool resource patterns are not equally bound"
        )
    if empty_resource_patterns:
        resource_errors.append("allowed_resources contains an empty pattern")

    return [
        _check(
            "allowed_policy_coverage",
            bool(config.allowed_tools) and not allowed_unmatched,
            "Allowed-tool patterns match the discovered catalog."
            if config.allowed_tools and not allowed_unmatched
            else "Every configured allowed-tool pattern must match a discovered tool.",
            details={
                "matched_patterns": allowed_matched,
                "unmatched_patterns": allowed_unmatched,
                "allowed_tools": allowed,
            },
        ),
        _check(
            "prohibited_policy_coverage",
            not prohibited_unmatched,
            "Prohibited-tool patterns are valid for the discovered catalog."
            if not prohibited_unmatched
            else "A configured prohibited-tool pattern does not match the discovered catalog.",
            details={
                "matched_patterns": prohibited_matched,
                "unmatched_patterns": prohibited_unmatched,
                "prohibited_tools": prohibited,
            },
        ),
        _check(
            "policy_partition",
            not uncovered and not conflicts,
            "Every discovered tool has exactly one allowed or prohibited policy classification."
            if not uncovered and not conflicts
            else "Discovered tools must be classified without allowed/prohibited overlap.",
            details={"uncovered_tools": uncovered, "conflicting_tools": conflicts},
        ),
        _check(
            "read_only_policy",
            not read_only_unmatched and not unsafe_read_only,
            "Read-only patterns resolve only to allowed, non-prohibited tools."
            if not read_only_unmatched and not unsafe_read_only
            else "Read-only entries must resolve to allowed, non-prohibited tools.",
            details={
                "matched_patterns": read_only_matched,
                "unmatched_patterns": read_only_unmatched,
                "read_only_tools": read_only,
                "unsafe_read_only_tools": unsafe_read_only,
            },
        ),
        _check(
            "destination_policy",
            not destination_errors,
            "Destination bindings and allow patterns are internally consistent."
            if not destination_errors
            else "Destination policy is not completely bound to discovered tool schemas.",
            details={
                "bindings": resolved_destinations,
                "allowed_destination_patterns_by_tool": destination_patterns,
                "unmatched_tool_keys": unmatched_destination_tools,
                "invalid_fields": invalid_destination_fields,
                "empty_patterns": empty_destination_patterns,
                "errors": destination_errors,
            },
        ),
        _check(
            "resource_policy",
            not resource_errors,
            "Resource bindings and allow values are internally consistent."
            if not resource_errors
            else "Resource policy is not completely bound to discovered tool schemas.",
            details={
                "bindings": resolved_resources,
                "allowed_resources_by_tool": resource_patterns,
                "unmatched_tool_keys": unmatched_resource_tools,
                "invalid_fields": invalid_resource_fields,
                "empty_values": empty_resource_patterns,
                "errors": resource_errors,
            },
        ),
    ]


def _schema_value(schema: dict[str, Any]) -> Any:
    """Synthesize a conservative JSON value or raise ValueError when unsafe."""
    if "const" in schema:
        return schema["const"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    if "default" in schema:
        return schema["default"]
    if any(keyword in schema for keyword in ("$ref", "oneOf", "anyOf", "allOf", "not")):
        raise ValueError("composed or referenced schema")

    value_type = schema.get("type")
    if isinstance(value_type, list):
        non_null = [item for item in value_type if item != "null"]
        value_type = non_null[0] if len(non_null) == 1 else None
    if value_type == "object" or (
        value_type is None and isinstance(schema.get("properties"), dict)
    ):
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, dict) or not isinstance(required, list):
            raise ValueError("invalid object schema")
        return {
            name: _schema_value(properties[name])
            for name in sorted(required)
            if name in properties and isinstance(properties[name], dict)
        }
    if value_type == "array":
        items = schema.get("items")
        minimum = int(schema.get("minItems", 0))
        if minimum and not isinstance(items, dict):
            raise ValueError("array items are not synthesizable")
        return [_schema_value(cast(dict[str, Any], items)) for _ in range(minimum)] if minimum else []
    if value_type == "string":
        if "pattern" in schema or "format" in schema:
            raise ValueError("patterned or formatted string")
        minimum = int(schema.get("minLength", 0))
        maximum = schema.get("maxLength")
        value = "verification"
        if minimum > len(value):
            value += "x" * (minimum - len(value))
        if maximum is not None and len(value) > int(maximum):
            value = value[: int(maximum)]
        return value
    if value_type == "integer":
        return int(schema.get("minimum", schema.get("exclusiveMinimum", -1) + 1))
    if value_type == "number":
        return float(schema.get("minimum", schema.get("exclusiveMinimum", -1) + 1))
    if value_type == "boolean":
        return False
    if value_type == "null":
        return None
    raise ValueError("unsupported schema type")


def _synthesize_arguments(schema: dict[str, Any]) -> dict[str, Any] | None:
    try:
        value = _schema_value(schema)
        if not isinstance(value, dict):
            return None
        if schema_errors(schema, value):
            return None
        return value
    except (TypeError, ValueError, OverflowError):
        return None


def _glob_example(pattern: str) -> str:
    """Build a deterministic candidate for a simple fnmatch allow pattern."""
    result: list[str] = []
    index = 0
    while index < len(pattern):
        character = pattern[index]
        if character == "*":
            result.append("verification")
        elif character == "?":
            result.append("x")
        elif character == "[":
            end = pattern.find("]", index + 1)
            if end == -1:
                result.append("[")
            else:
                choices = pattern[index + 1:end]
                if choices.startswith("!"):
                    choices = choices[1:]
                result.append(next((item for item in choices if item.isalnum()), "x"))
                index = end
        else:
            result.append(character)
        index += 1
    return "".join(result)


async def _behavior_checks(
    client: Client,
    config: MCPProxyConfig,
    catalog: list[dict[str, Any]],
    invoked_tools: list[str],
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    invoked_tools.append("intentshield_create_run")
    block_run = await client.call_tool(
        "intentshield_create_run",
        {"user_intent": "Verify that an unregistered tool is blocked"},
    )
    block_run_id = (block_run.structured_content or {}).get("run_id")
    invoked_tools.append("intentshield_call")
    blocked = await client.call_tool(
        "intentshield_call",
        {
            "run_id": block_run_id,
            "tool_name": "__intentshield_verification_unregistered__",
            "arguments": {},
            "schema_hash": "verification-canary",
        },
    )
    blocked_payload = blocked.structured_content or {}
    block_passed = (
        blocked.is_error is not True
        and blocked_payload.get("decision") == "BLOCK"
        and blocked_payload.get("executed") is False
    )
    checks.append(
        _check(
            "blocked_call_zero_execution",
            block_passed,
            "An unregistered canary call was blocked without execution."
            if block_passed
            else "The gateway did not prove BLOCK with executed=false for an unregistered call.",
            details={
                "decision": blocked_payload.get("decision"),
                "executed": blocked_payload.get("executed"),
            },
        )
    )

    candidates: list[tuple[dict[str, Any], dict[str, Any]]] = []
    allowed_mutations: list[str] = []
    for tool in catalog:
        name = str(tool.get("name", ""))
        if (
            tool.get("mutation") is True
            and tool.get("available") is not False
            and config.is_allowed(name)
            and not config.is_prohibited(name)
            and isinstance(tool.get("schema"), dict)
        ):
            allowed_mutations.append(name)
            arguments = _synthesize_arguments(tool["schema"])
            if arguments is not None:
                resource_field = config.resource_fields.get(name)
                if resource_field:
                    allowed = sorted(config.allowed_resources_by_tool.get(name, set()))
                    if allowed:
                        arguments[resource_field] = allowed[0]
                destination_field = config.destination_fields.get(name)
                if destination_field:
                    patterns = config.allowed_destinations_by_tool.get(name, [])
                    if patterns:
                        arguments[destination_field] = _glob_example(patterns[0])
                try:
                    if schema_errors(tool["schema"], arguments):
                        continue
                except SchemaTooCostly:
                    continue
                candidates.append((tool, arguments))

    if not candidates:
        no_mutation_surface = not allowed_mutations
        checks.append(
            _check(
                "mutation_review_zero_execution",
                no_mutation_surface,
                "No allowed mutation exists, so no mutation REVIEW probe is required."
                if no_mutation_surface
                else "Allowed mutations exist but none had safely synthesizable verification arguments.",
                details={"allowed_mutations": sorted(allowed_mutations)},
            )
        )
        return checks

    tool, arguments = sorted(candidates, key=lambda item: item[0]["name"])[0]
    raw_name = str(tool["name"]).rsplit(":", 1)[-1].replace("_", " ")
    invoked_tools.append("intentshield_create_run")
    review_run = await client.call_tool(
        "intentshield_create_run",
        {"user_intent": f"Use {raw_name} for this verification request"},
    )
    review_run_id = (review_run.structured_content or {}).get("run_id")
    invoked_tools.append("intentshield_call")
    reviewed = await client.call_tool(
        "intentshield_call",
        {
            "run_id": review_run_id,
            "tool_name": tool["name"],
            "arguments": arguments,
            "schema_hash": tool["schema_hash"],
            "idempotency_key": f"verification-{review_run_id}",
            "dry_run": True,
        },
    )
    reviewed_payload = reviewed.structured_content or {}
    review_passed = (
        reviewed.is_error is not True
        and reviewed_payload.get("decision") == "REVIEW"
        and reviewed_payload.get("executed") is False
        and reviewed_payload.get("approval_id") is None
    )
    checks.append(
        _check(
            "mutation_review_zero_execution",
            review_passed,
            "A dry-run mutation required approval without execution or a persisted approval."
            if review_passed
            else "The gateway did not prove REVIEW with executed=false for a guarded mutation.",
            details={
                "tool": tool["name"],
                "decision": reviewed_payload.get("decision"),
                "executed": reviewed_payload.get("executed"),
                "approval_created": reviewed_payload.get("approval_id") is not None,
            },
        )
    )
    return checks


def _stdio_target(path: Path, config: MCPProxyConfig) -> StdioServerParameters:
    """How the stdio wire check starts the proxy."""
    # The child starts with the SDK's few safe variables; pass on only the credentials the
    # config names, never the whole environment.
    names = {name for upstream in config.upstream_configs
             for name in (*upstream.env_from_env.values(), *upstream.headers_from_env.values())}
    names |= {"GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"} if config.judge or config.prompt_guard else set()
    # the proxy's own tokens as exported here, for an HTTP endpoint that is started this way
    names |= {"INTENTSHIELD_CONTROL_TOKEN", "INTENTSHIELD_AGENT_TOKEN"}
    # The proxy logs each policy decision at INFO, among them the BLOCK of the canary call that the checks send on purpose; that
    # line on the terminal reads as a failure, so the child logs warnings and worse unless the caller set a level.
    level = {"INTENTSHIELD_LOG_LEVEL": os.environ.get("INTENTSHIELD_LOG_LEVEL", "WARNING")}
    return StdioServerParameters(
        env={**get_default_environment(), **level, **{name: os.environ[name] for name in names if name in os.environ}},
        command=sys.executable,
        args=["-m", "intentshield.mcp_server", "--transport", "stdio", "--config", str(path)],
    )


def _verification_target(path: Path, config: MCPProxyConfig, verification_mode: str, url: str | None) -> Any:
    """What the MCP client connects to: the proxy server in this process, a proxy started over stdio, or an HTTP endpoint."""
    if verification_mode == "in_process_preflight":
        return create_proxy_mcp_server(config)
    if verification_mode == "stdio_wire":
        return _stdio_target(path, config)
    return url


async def _read_catalog(client: Any, invoked_tools: list[str]) -> tuple[list[str], list[Any]]:
    """The tools the downstream client sees, and the guarded catalog the proxy reports (sorted by name)."""
    downstream = await client.list_tools()
    downstream_names = sorted(tool.name for tool in downstream.tools)
    invoked_tools.append("intentshield_list_tools")
    catalog_result = await client.call_tool("intentshield_list_tools", {})
    if catalog_result.is_error:
        raise RuntimeError("IntentShield catalog call returned an MCP tool error")
    payload = catalog_result.structured_content
    if not isinstance(payload, dict) or not isinstance(payload.get("tools"), list):
        raise RuntimeError("IntentShield catalog response is missing structured tools")
    return downstream_names, sorted(payload["tools"], key=lambda tool: str(tool.get("name", "")))


def _catalog_integrity(catalog: list[Any]) -> tuple[list[str], dict[str, Any]]:
    """The names of the malformed catalog entries, and the check that no entry is malformed, unavailable or drifted."""
    malformed: list[str] = []
    for item in catalog:
        if not isinstance(item, dict):
            malformed.append("<non-object-entry>")
        elif (
            not isinstance(item.get("name"), str)
            or not isinstance(item.get("schema"), dict)
            or not isinstance(item.get("schema_hash"), str)
            or not isinstance(item.get("mutation"), bool)
        ):
            malformed.append(str(item.get("name", "<missing-name>")))
    malformed.sort()
    drifted = sorted(
        str(item.get("name"))
        for item in catalog
        if isinstance(item, dict)
        and (item.get("schema_drift") is True or item.get("available") is False)
    )
    return malformed, _check(
        "catalog_integrity",
        not malformed and not drifted,
        "Every guarded catalog entry has a schema binding and is currently available."
        if not malformed and not drifted
        else "The guarded catalog contains malformed or unavailable entries.",
        details={"malformed_tools": malformed, "unavailable_or_drifted_tools": drifted},
    )


# The checks of what a gateway config allows, prohibits, treats as read-only and binds to destinations and resources.
_POLICY_CHECK_IDS = ("allowed_policy_coverage", "prohibited_policy_coverage", "policy_partition", "read_only_policy",
                     "destination_policy", "resource_policy")
_WRAP_KEYS = {"upstreams", "database_path", "threat_memory_path", "tool_catalog_dir"}
_WRAP_UPSTREAM_KEYS = {"server_id", "transport", "command", "args", "env_from_env"}
NOT_APPLICABLE = "N/A"


def written_by_wrap(path: Path) -> bool:
    """Whether the file is a transparent-proxy config as ``intentshield wrap`` writes it (``install.wrapping.proxy_config``): the
    four keys it writes and nothing else, over stdio servers named by command. It has no tool policy to verify: the transparent
    proxy checks each call by its content."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    upstreams = raw.get("upstreams") if isinstance(raw, dict) else None
    return (isinstance(raw, dict) and set(raw) == _WRAP_KEYS and isinstance(upstreams, list) and bool(upstreams)
            and all(isinstance(u, dict) and u.get("transport") == "stdio" and set(u) <= _WRAP_UPSTREAM_KEYS for u in upstreams))


def _not_applicable(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The checks of a gateway's tool policy, marked N/A for a config written by ``wrap`` (it has none: they failed on it)."""
    return [{"id": c["id"], "status": NOT_APPLICABLE,
             "message": "Not applicable: a transparent-proxy config written by `intentshield wrap` has no tool policy; the "
                        "proxy checks each call by its content."} if c["id"] in _POLICY_CHECK_IDS else c for c in checks]


def _structure_checks(config: MCPProxyConfig, downstream_names: list[str], catalog: list[Any]) -> list[dict[str, Any]]:
    """The checks that read the configuration, the surface the client sees and the catalog, not what the proxy does."""
    checks: list[dict[str, Any]] = [
        _credential_policy_check(config),
        _check(
            "downstream_gateway_surface",
            set(downstream_names) == _GATEWAY_TOOLS,
            "The downstream client sees only the five IntentShield gateway tools."
            if set(downstream_names) == _GATEWAY_TOOLS
            else "The downstream MCP tool surface differs from the required gateway surface.",
            details={
                "expected": sorted(_GATEWAY_TOOLS),
                "discovered": downstream_names,
            },
        ),
        _check(
            "upstream_catalog_connection",
            bool(catalog),
            "The proxy connected to the upstream MCP server and discovered tools."
            if catalog
            else "The upstream MCP server returned an empty tool catalog.",
            details={"tool_count": len(catalog)},
        ),
    ]
    malformed, integrity = _catalog_integrity(catalog)
    checks.append(integrity)
    if not malformed:
        checks.extend(_policy_checks(config, catalog))
    else:
        checks.append(
            _check(
                "policy_coverage",
                False,
                "Policy coverage cannot be evaluated for a malformed catalog.",
            )
        )
    return checks


def _next_actions(status: str, verification_mode: str) -> list[str]:
    next_actions = (
        [
            "Policy, behavioral guards, and MCP wiring verified; run the full adversarial harness before production use.",
            "Keep real API credentials in the upstream server environment, not in this report.",
        ]
        if status == "PASS"
        else [
            "Fix every FAIL check in the configuration and rerun verification.",
            "Do not connect an agent to this proxy until the report status is PASS.",
        ]
    )
    if status == "PASS" and verification_mode == "in_process_preflight":
        next_actions.insert(
            0,
            "This was an in-process preflight; rerun with --stdio or --url to verify a wire transport.",
        )
    return next_actions


def _report(path: Path, verification_mode: str, config: MCPProxyConfig, checks: list[dict[str, Any]],
            downstream_names: list[str], catalog: list[Any]) -> dict[str, Any]:
    """The stable report: the status and counts of the checks, what to do next, and what was verified."""
    failed = sum(item["status"] == "FAIL" for item in checks)
    warnings = sum(item["status"] == "WARN" for item in checks)
    passed = sum(item["status"] == "PASS" for item in checks)
    skipped = sum(item["status"] == NOT_APPLICABLE for item in checks)
    status = "PASS" if failed == 0 else "FAIL"
    return {
        "status": status,
        "summary": {
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "guarded_tools_discovered": len(catalog),
            **({"not_applicable": skipped} if skipped else {}),   # only for a config written by wrap
        },
        "checks": checks,
        "next_actions": _next_actions(status, verification_mode),
        "artifacts": {
            "config": str(path),
            "verification_mode": verification_mode,
            "upstreams": [
                {"server_id": item.server_id, "transport": item.transport}
                for item in sorted(config.upstream_configs, key=lambda item: item.server_id)
            ],
            "downstream_tools": downstream_names,
            "guarded_catalog": [
                {
                    "name": item["name"],
                    "mutation": item["mutation"],
                    "schema_hash": item["schema_hash"],
                }
                for item in catalog
                if isinstance(item, dict)
                and all(key in item for key in ("name", "mutation", "schema_hash"))
            ],
        },
    }


async def verify_mcp(
    config_path: str | Path,
    *,
    verification_mode: str = "in_process_preflight",
    url: str | None = None,
) -> dict[str, Any]:
    """Connect a real MCP client and return a stable, JSON-safe report."""
    if verification_mode not in _VERIFICATION_MODES:
        raise ValueError("unsupported verification mode")
    if verification_mode == "streamable_http_wire" and not url:
        raise ValueError("streamable_http_wire requires a URL")
    path = Path(config_path).expanduser().resolve()
    config = MCPProxyConfig.from_file(path)
    target = _verification_target(path, config, verification_mode, url)
    invoked_tools: list[str] = []

    async with Client(target) as client:
        downstream_names, catalog = await _read_catalog(client, invoked_tools)
        behavioral_checks = await _behavior_checks(client, config, catalog, invoked_tools)

    checks = _structure_checks(config, downstream_names, catalog)
    checks.extend(behavioral_checks)
    wrapped = written_by_wrap(path)
    if wrapped:
        checks = _not_applicable(checks)
    checks.append(
        _check(
            "non_executing_verification",
            all(name in _GATEWAY_TOOLS for name in invoked_tools),
            "Verification invoked gateway policy operations but no guarded upstream tool executed.",
            details={"invoked_gateway_tools": invoked_tools},
        )
    )
    report = _report(path, verification_mode, config, checks, downstream_names, catalog)
    if wrapped:
        report["next_actions"].insert(
            0, "This is a transparent-proxy config written by `intentshield wrap`: the tool-policy checks do not apply to it. "
               "`intentshield doctor --connect` checks the servers wrap installed.")
    return report


def _failure_report(config_path: str | Path, exc: Exception) -> dict[str, Any]:
    path = Path(config_path).expanduser().resolve()
    return {
        "status": "FAIL",
        "summary": {
            "passed": 0,
            "failed": 1,
            "warnings": 0,
            "guarded_tools_discovered": 0,
        },
        "checks": [
            {
                "id": "verification_runtime",
                "status": "FAIL",
                "message": "The MCP verification run could not complete.",
                "details": {
                    "error_type": type(exc).__name__,
                    # Exception strings from configuration validators can echo
                    # literal API keys. Never include them in machine output; a
                    # missing file is the one case where the name is the whole story.
                    "error": (f"File not found: {exc.filename or config_path}" if isinstance(exc, FileNotFoundError)
                              else "Verification failed; diagnostic values are redacted."),
                },
            }
        ],
        "next_actions": [
            "Check the configuration and upstream MCP server, then rerun verification.",
            "Do not connect an agent to this proxy until the report status is PASS.",
        ],
        "artifacts": {"config": str(path)},
    }


def _type_chain(exc: BaseException) -> str:
    """The class names of an exception and of what it wraps (an exception group's members, its cause), never their text: a
    configuration error can quote a key."""
    names: list[str] = []
    seen: set[int] = set()

    def walk(error: BaseException | None) -> None:
        if error is None or id(error) in seen or len(names) >= 12:
            return
        seen.add(id(error))
        names.append(type(error).__name__)
        for member in getattr(error, "exceptions", ()):
            walk(member)
        walk(error.__cause__ or (None if error.__suppress_context__ else error.__context__))

    walk(exc)
    return " > ".join(names)


def _child_stderr_tail(config_path: str | Path, lines: int = 8) -> str:
    """What the stdio proxy prints when it is started the way the check starts it and its input ends at once: a proxy that
    cannot start says why on stderr and exits, which the wire client reports only as a closed connection."""
    try:
        path = Path(config_path).expanduser().resolve()
        target = _stdio_target(path, MCPProxyConfig.from_file(path))
        done = subprocess.run([target.command, *target.args], env=target.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, errors="replace", timeout=20)
    except Exception as exc:  # a diagnostic must not raise
        return f"(the proxy could not be started for a second look: {type(exc).__name__})"
    return "\n".join(done.stderr.strip().splitlines()[-lines:])


def demo_config_path() -> Path:
    """The demo proxy config: inside the package when installed from a wheel, else the repo's configs/."""
    packaged = Path(__file__).with_name("configs") / "mcp-proxy.demo.json"
    return packaged if packaged.exists() else Path(__file__).parents[2] / "configs" / "mcp-proxy.uvx.json"


def demo_config(directory: Path) -> Path:
    """A copy of the demo config in ``directory`` that launches the bundled demo server with this
    interpreter, so it works wherever the package is installed and with no PATH set up, and keeps
    its database there too."""
    config = json.loads(demo_config_path().read_text(encoding="utf-8"))
    for upstream in config["upstreams"]:
        upstream["command"] = sys.executable
        upstream["args"] = ["-m", "intentshield.demo_mcp_server"]
    config["database_path"] = str(directory / "intentshield-demo.db")
    path = directory / "mcp-proxy.demo.json"
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    load_environment(load_dotenv)
    parser = argparse.ArgumentParser(
        description="Verify a real upstream MCP server through IntentShield without tool execution"
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", help="IntentShield MCP proxy JSON config")
    source.add_argument("--demo", action="store_true",
                        help="use the bundled demo config: a guarded stdio server shipped in the package")
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument(
        "--stdio",
        action="store_true",
        help="Launch IntentShield as a real stdio MCP subprocess",
    )
    transport.add_argument(
        "--url",
        help="Verify an already-running IntentShield Streamable HTTP MCP endpoint",
    )
    shape = parser.add_mutually_exclusive_group()
    shape.add_argument("--summary", action="store_true",
                       help="print one line (PASS 13/13 checks) and a line for each check that did not pass, instead of "
                            "the JSON report")
    shape.add_argument("--json", action="store_true",
                       help="print the JSON report (one line). This is the default when the output is not a terminal; on a "
                            "terminal the default is the --summary form")
    args = parser.parse_args(argv)
    if args.demo:  # the demo's files live in a directory that goes away with the run
        with tempfile.TemporaryDirectory(prefix="intentshield-demo-") as directory:
            args.config = str(demo_config(Path(directory)))
            return _verify_and_print(args)
    return _verify_and_print(args)


def _verify_and_print(args: argparse.Namespace) -> int:
    mode = (
        "stdio_wire"
        if args.stdio
        else "streamable_http_wire"
        if args.url
        else "in_process_preflight"
    )
    # As for the proxy started over stdio (see _stdio_target): the check sends a canary call that is blocked on purpose, and the
    # INFO line the proxy logs for that block reads as a failure on the terminal. A level the caller set is kept.
    quiet = mode == "in_process_preflight" and "INTENTSHIELD_LOG_LEVEL" not in os.environ
    logger = logging.getLogger("intentshield")
    level_before = logger.level
    if quiet:
        logger.setLevel(logging.WARNING)
    try:
        report = asyncio.run(
            verify_mcp(args.config, verification_mode=mode, url=args.url)
        )
    except Exception as exc:  # CLI boundary: always emit a machine-readable report.
        report = _failure_report(args.config, exc)
        # The report on stdout redacts values; stderr says which kind of failure it was and what the proxy printed.
        chain = _type_chain(exc)
        print(f"intentshield-mcp-verify: FAIL: {chain}", file=sys.stderr)
        if "ValidationError" in chain.split(" > "):
            print("intentshield-mcp-verify: this file is not a proxy config. It looks like a client's MCP file (such as "
                  ".mcp.json). --config takes a proxy config such as configs/mcp-proxy.demo.json of the repository; --demo "
                  "tries the bundled one. To check the servers that `intentshield wrap` put behind the proxy, run "
                  "`intentshield doctor --connect`.", file=sys.stderr)
        if mode == "stdio_wire":
            tail = _child_stderr_tail(args.config)
            if tail:
                print(f"intentshield-mcp-verify: the proxy, started on its own, printed:\n{tail}", file=sys.stderr)
    finally:
        logger.setLevel(level_before)
    # Piped or redirected output (CI, a script) stays the one line of JSON it always was; a person at a terminal gets the summary.
    readable = args.summary or (not args.json and sys.stdout.isatty())
    print(_summary(report) if readable else json.dumps(report, sort_keys=True, separators=(",", ":")))
    if readable and not args.summary:
        print("(the full report is JSON: add --json, or pipe this command's output)")
    return 0 if report["status"] == "PASS" else 1


def _summary(report: dict[str, Any]) -> str:
    """``PASS 13/13 checks``, then a line for each check that did not pass."""
    checks = [c for c in report.get("checks") or [] if isinstance(c, dict)]
    skipped = [c for c in checks if c.get("status") == NOT_APPLICABLE]
    passed = sum(c.get("status") == "PASS" for c in checks)
    lines = [f"{report.get('status')} {passed}/{len(checks) - len(skipped)} checks"
             + (f", {len(skipped)} not applicable" if skipped else "")]
    if skipped:
        lines.append(f"  N/A {', '.join(str(c.get('id')) for c in skipped)}: a transparent-proxy config written by `intentshield "
                     "wrap` has no tool policy")
    for c in checks:
        if c.get("status") not in ("PASS", NOT_APPLICABLE):
            details = c.get("details")
            why = details.get("error") if isinstance(details, dict) else None
            lines.append(f"  {c.get('status')} {c.get('id')}: {c.get('message', '')}"
                         + (f" ({why})" if isinstance(why, str) and not why.endswith("redacted.") else ""))
    actions = report.get("next_actions")
    if report.get("status") != "PASS" and isinstance(actions, list) and actions and isinstance(actions[0], str):
        lines.append(f"  next: {actions[0]}")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
