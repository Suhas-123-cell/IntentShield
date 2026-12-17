# Other tools and when to pick them

This page is as read on the projects' public pages on 2026-12-16, and on 2026-12-17 for Doberman, ai-guardian and Prempti, for
Belay and for how dcg allows a command and fails. Those
projects change, so their own pages are the authority and any detail here may be out of date. The list is not a survey of every tool.
A line that says what a project does uses its own description as far as it could be read; what the pages did not say is left out.
It does not pick an overall best. The table at the end marks IntentShield ahead of, level with or behind the others, one capability
at a time, on what the pages describe: it is not a measurement of how well any tool catches an attack.

## Shell and git guards

- **[cc-safety-net](https://github.com/kenryu42/cc-safety-net).** Parses shell semantics and blocks destructive git and
  filesystem commands and secret reads, also inside `bash -c` and `python -c`. It lists 14 to 16 agents, runs on Windows, macOS and
  Linux, and has presets, custom rules, team policy and Terraform, AWS, gcloud and Azure rulebooks. MIT. Pick it for shell and git
  commands across many agents or on Windows, or when you need your own rules. IntentShield adds the MCP side.
- **[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) (dcg).** A Rust hook for destructive
  shell, git and filesystem commands, with native integrations for 16 or more agents, over 50 packs (databases, Kubernetes, Docker,
  cloud, Terraform), a documented fail-open and fail-closed table, signed releases and a latency claim in the sub-millisecond range.
  The user can allow a blocked command once or on an allowlist. Its default is fail-open (input it cannot parse is allowed),
  with a setting for fail-closed.
  The licence is MIT with a rider that grants no rights to OpenAI, Anthropic or their affiliates, which is a custom licence to read
  before you adopt it at work. Pick it for packs beyond shell and git, for speed or for Windows.
- **[TracineHQ/guard](https://github.com/TracineHQ/guard).** Safety hooks for Claude Code only, with a decision log and a shadow mode
  that logs without enforcing. POSIX only, Apache-2.0. Pick it to watch what a hook would do before it blocks anything.

## Guards for coding agents that also cover MCP calls

- **[Doberman](https://github.com/fu351/doberman-core).** Hooks that gate built-in and MCP tool calls on Claude Code, with
  experimental Codex CLI and Cursor adapters, and an MCP proxy (`doberman serve`) for other clients. Verdicts are PASS, AUTH or BLOCK,
  and it is fail-closed. It keeps a taint ledger of untrusted values and a decision log, and has strictness modes, a policy file and
  plugin rules. Apache-2.0. Its page does not claim detection of poisoned descriptions or rug pulls. Pick it for a decision log and
  a policy file; the hook-plus-proxy design is close to IntentShield's.
- **[Belay](https://github.com/SECBLOK/belay).** Hooks for Claude Code, Codex, Cursor and Hermes, and a fail-closed MCP proxy
  that gates every call and scans tool responses. It has a log-only mode, a hash-chained audit log and a static scanner.
  AGPL-3.0-or-later (check it before use at work), with a commercial edition. Pick it for a log-only mode, an audit log or more
  harnesses; its feature set is the closest to IntentShield's.
- **[ai-guardian](https://pypi.org/project/ai-guardian/).** From Red Hat Product Security. Python hooks for Claude Code, Cursor,
  Copilot CLI, Codex CLI, Windsurf, Gemini CLI, Kiro, Cline, OpenCode and others, with enforcement that varies by integration. MCP
  servers and skills are blocked by default. It scans for secrets and personal data with a separately installed scanner and has
  machine-learning detection of prompt injection, with a stated limit on novel attacks. Scanner errors follow a policy that lets the
  call continue by default. Apache-2.0. Pick it for many harnesses, secret scanning or blocking MCP servers by default.
- **[Prempti](https://prempti.falco.org/).** An experimental guardrail for coding agents: Claude Code now, Codex planned. Falco
  YAML rules, allow, deny and ask, a monitor mode, and an audit trail that covers MCP calls. Installs on Windows, macOS and Linux.
  Apache-2.0. Pick it for Falco rules, a monitor mode or Windows.

## MCP scanners and gateways

- **[Snyk agent-scan](https://github.com/snyk/agent-scan).** Scans MCP servers and skills on 14 clients for prompt injection, tool
  poisoning and malware. It needs a Snyk token and sends tool names, descriptions and config to Snyk's API. Apache-2.0. Pick it for a
  cloud-backed scan across many clients, or signed binaries. Its README also lists a `guard` command that installs, uninstalls or shows
  the status of an Agent Guard hook, and a background mode that reports to Snyk Evo; it does not describe what the hook blocks.
- **[Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner).** A scanner for MCP servers, tools, prompts and resources
  with YARA rules (no key), an LLM analyser, a Cisco API analyser, behavioural source analysis, VirusTotal and pip-audit.
  Whether it also acts at run time is not stated here. Pick it to analyse a server's code and dependencies.
- **[Lasso mcp-gateway](https://github.com/lasso-security/mcp-gateway).** A plugin gateway with secret masking, PII checks, and a
  reputation scanner that blocks servers scoring below 30. Prompt-injection checks go through Lasso's API plugin. MIT. Pick it for
  server reputation scores or a hosted detector.
- **[Invariant Gateway](https://github.com/invariantlabs-ai/invariant-gateway).** A proxy for LLM and MCP traffic that traces it to
  Invariant Explorer, with guardrails set per project there. Apache-2.0. Pick it for tracing and a policy language.
- **[IBM ContextForge](https://github.com/IBM/mcp-context-forge).** A gateway and registry for MCP, A2A and REST with discovery, auth,
  rate limits, OpenTelemetry and plugins, as a container, a Helm chart and a PyPI package. Apache-2.0. It is a different category:
  pick it for an organisation-wide gateway.

## Where IntentShield stands

**Pick IntentShield when** you use MCP servers whose tool descriptions and results you do not trust, and you want checks that run on
your machine with no key and no service, plus one conservative layer for shell commands (`--builtin-tools`, opt-in). **Pick another
tool when** you need wider rules for infrastructure and database commands than our opt-in pack of asks, Windows, custom rules,
or hooks for more than its four harnesses
(Claude Code, Codex CLI, Cursor and Gemini CLI).

| Capability | Compared with | IntentShield |
|---|---|---|
| Rule breadth for shell and git, infrastructure and database commands | cc-safety-net, dcg | behind |
| Harnesses (it has hooks for 4) and Windows | cc-safety-net, dcg | behind |
| Harnesses (it has hooks for 4) | ai-guardian | behind |
| Harnesses with a hook (4 against 1; its page says Codex is planned) | Prempti | ahead |
| Windows, monitor mode | Prempti | behind |
| Custom rules | cc-safety-net | behind |
| Hook speed (about 70 ms per event) | dcg | behind |
| Checks on MCP calls: argument provenance, description pinning, result checks (their pages name no MCP checks) | cc-safety-net, dcg | ahead |
| Description pinning and rug-pull checks (its page does not claim them) | Doberman | ahead |
| Hook plus proxy plus a taint record of untrusted values | Doberman | level |
| Policy file | Doberman | behind |
| Log-only mode for the proxy too (ours: the hooks only), hash-chained audit log, number of harnesses | Belay | behind |
| Description pinning and argument provenance (its page names response scanning only) | Belay | ahead |
| Allow once, and a list that allows a blocked command (ours relaxes an ask, never a refusal) | dcg | behind |
| Refusing what it cannot read by default (its default is fail-open) | dcg | ahead |
| Injection and poisoning checks with no key and no service | Snyk agent-scan, Lasso | ahead |
| Checks of tool text with no key (its YARA rules) | Cisco mcp-scanner | level |
| Fail-closed launcher and documented verdict handling per harness | ai-guardian | ahead |
| Documents unsure decisions and limits | dcg | level |
| Signed releases, shadow mode, tracing, reputation scores, server-code analysis | dcg, TracineHQ, Invariant, Lasso, Cisco | behind |
| Scale, deployment options, community | ContextForge | behind |

IntentShield's own limits are in [rules.md](rules.md#known-limits) and [SECURITY.md](../SECURITY.md).
