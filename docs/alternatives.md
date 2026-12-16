# Other tools and when to pick them

This page is as read on the projects' public pages on 2026-12-16. Those projects change, so their own pages are the authority and
any detail here may be out of date. It ranks nothing and does not say which tool is best. A line that says what a project does uses
its own description as far as it could be read; what the pages did not say is left out.

## Shell and git guards

- **[cc-safety-net](https://github.com/kenryu42/cc-safety-net).** Parses shell semantics and blocks destructive git and
  filesystem commands and secret reads, also inside `bash -c` and `python -c`. It lists 14 to 16 agents, runs on Windows, macOS and
  Linux, and has presets, custom rules, team policy and Terraform, AWS, gcloud and Azure rulebooks. MIT. Pick it for shell and git
  commands across many agents or on Windows, or when you need your own rules. IntentShield adds the MCP side.
- **[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) (dcg).** A Rust hook for destructive
  shell, git and filesystem commands, with native integrations for 16 or more agents, over 50 packs (databases, Kubernetes, Docker,
  cloud, Terraform), a documented fail-open and fail-closed table, signed releases and a latency claim in the sub-millisecond range.
  Pick it for packs beyond shell and git, for speed or for Windows.
- **[TracineHQ/guard](https://github.com/TracineHQ/guard).** Safety hooks for Claude Code only, with a decision log and a shadow mode
  that logs without enforcing. POSIX only, Apache-2.0. Pick it to watch what a hook would do before it blocks anything.

## MCP scanners and gateways

- **[Snyk agent-scan](https://github.com/snyk/agent-scan).** Scans MCP servers and skills on 14 clients for prompt injection, tool
  poisoning and malware. It needs a Snyk token and sends tool names, descriptions and config to Snyk's API. Apache-2.0. Pick it for a
  cloud-backed scan across many clients, or signed binaries.
- **[Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner).** A scanner for MCP servers, tools, prompts and resources
  with YARA rules (no key), an LLM analyser, a Cisco API analyser, behavioural source analysis, VirusTotal and pip-audit. It
  does not intercept calls at run time. Pick it to analyse a server's code and dependencies.
- **[Lasso mcp-gateway](https://github.com/lasso-security/mcp-gateway).** A plugin gateway with secret masking, PII checks, and a
  reputation scanner that blocks servers scoring below 30. Prompt-injection checks go through Lasso's API plugin. MIT. Pick it for
  server reputation scores or a hosted detector.
- **[Invariant Gateway](https://github.com/invariantlabs-ai/invariant-gateway).** A proxy for LLM and MCP traffic that traces it to
  Invariant Explorer, with guardrails set per project there. Apache-2.0. Pick it for tracing and a policy language.
- **[IBM ContextForge](https://github.com/IBM/mcp-context-forge).** A gateway and registry for MCP, A2A and REST with discovery, auth,
  rate limits, OpenTelemetry and plugins, as a container, a Helm chart and a PyPI package. Apache-2.0. It is a different category:
  pick it for an organisation-wide gateway.

## Where IntentShield stands

| Capability | Compared with | IntentShield |
|---|---|---|
| Rule breadth for shell and git, infrastructure and database commands | cc-safety-net, dcg | behind |
| Harnesses (it has hooks for 4) and Windows | cc-safety-net, dcg | behind |
| Custom rules | cc-safety-net | behind |
| Hook speed (about 70 ms per event) | dcg | behind |
| Checks on MCP calls: argument provenance, description pinning, result checks (their pages name no MCP checks) | cc-safety-net, dcg | ahead |
| Injection and poisoning checks with no key and no service | Snyk agent-scan, Lasso | ahead |
| Enforces at run time | Cisco mcp-scanner | ahead |
| Documents unsure decisions and limits | dcg | level |
| Signed releases, shadow mode, tracing, reputation scores, server-code analysis | dcg, TracineHQ, Invariant, Lasso, Cisco | behind |
| Scale, deployment options, community | ContextForge | behind |

IntentShield's own limits are in [rules.md](rules.md#known-limits) and [SECURITY.md](../SECURITY.md).
