# Other tools and when to pick them

> Describes main; the PyPI release 0.4.6 differs: see [CHANGELOG.md#unreleased](../CHANGELOG.md#unreleased).

This page is as read on the projects' public pages on 2026-12-16, and on 2026-12-17 for Doberman, ai-guardian and Prempti, for
Belay and for how dcg allows a command and fails. Those
projects change, so their own pages are the authority and the list is not a survey of every tool.
Where a page was silent, nothing is claimed. The scanner and explain rows are from the 2026-12-21 review notes.
The table marks IntentShield ahead, level or behind, one capability at a time, on what the pages describe; it is not a measurement
of how well any tool catches an attack.

## Shell and git guards

- **[cc-safety-net](https://github.com/kenryu42/cc-safety-net).** Parses shell semantics and blocks destructive git and
  filesystem commands and secret reads. It lists 14 to 16 agents, runs on Windows, macOS and
  Linux, and has presets, custom rules, team policy and Terraform, AWS, gcloud and Azure rulebooks. MIT. Pick it for shell and git
  across many agents, Windows or your own rules.
- **[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) (dcg).** A Rust hook for destructive
  shell, git and filesystem commands, with native integrations for 16 or more agents, over 50 packs (databases, Kubernetes, Docker,
  cloud, Terraform; only the filesystem, git and disk packs are on until enabled), signed releases and a sub-millisecond latency
  claim. A blocked command can be allowed once or on an allowlist. Malformed hook input is allowed with a warning unless `general.fail_closed` is set; a command it cannot finish
  checking is asked about by default. MIT with a rider that grants no rights to OpenAI, Anthropic or their affiliates: read it before adopting it at work. Pick it for packs beyond shell and git, for speed or for Windows.
- **[TracineHQ/guard](https://github.com/TracineHQ/guard).** Safety hooks for Claude Code only, with a decision log and a shadow mode
  that logs without enforcing. POSIX only, Apache-2.0.

## Guards for coding agents that also cover MCP calls

- **[Doberman](https://github.com/fu351/doberman-core).** Hooks that gate built-in and MCP tool calls on Claude Code, with
  experimental Codex CLI and Cursor adapters and an MCP proxy. It is fail-closed, keeps a taint ledger
  of untrusted values and a decision log, and has a policy file and plugin rules. Apache-2.0. Its page does not claim detection of poisoned descriptions or rug pulls. Pick it for a policy file.
- **[Belay](https://github.com/SECBLOK/belay).** Hooks for Claude Code, Codex, Cursor and Hermes, and a fail-closed MCP proxy
  that gates every call and scans tool responses. It has a log-only mode, a hash-chained audit log and a static `scan` (AST, taint, YARA, OSV;
  SARIF 2.1.0).
  AGPL-3.0-or-later (check it before work use), with a commercial edition. Pick it for log-only mode, an audit log or more harnesses.
- **[ai-guardian](https://pypi.org/project/ai-guardian/).** From Red Hat Product Security. Python hooks for Claude Code, Cursor,
  Copilot CLI, Codex CLI, Gemini CLI and others, with enforcement that varies by integration. MCP
  servers and skills are blocked by default. It scans for secrets and personal data with a separately installed scanner and has
  machine-learning detection of prompt injection. Scanner errors let calls continue by default. Apache-2.0. Pick it for many harnesses, secret scanning or blocking MCP servers by default.
- **[Prempti](https://prempti.falco.org/).** An experimental guardrail for coding agents: Claude Code now, Codex planned. Falco
  YAML rules, allow, deny and ask, a monitor mode and an audit trail covering MCP calls. Installs on Windows, macOS, Linux.
  Apache-2.0. Pick it for Falco rules or Windows.

## MCP scanners and gateways

- **[Snyk agent-scan](https://github.com/snyk/agent-scan).** Scans MCP servers and skills on 14 clients for prompt injection, tool
  poisoning and malware. It needs a Snyk token and sends tool names, descriptions and config to Snyk's API. Apache-2.0. Pick it for a
  cloud-backed scan across many clients. Its README also lists a `guard` command that installs, uninstalls or shows the status of an Agent Guard hook, and a background mode that reports to Snyk Evo; it does not say what the hook blocks.
- **[Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner).** A scanner for MCP servers, tools, prompts and resources
  with YARA rules (no key), an LLM analyser, a Cisco API analyser, behavioural source analysis and VirusTotal.
  Pick it to analyse server code.
- **[Lasso mcp-gateway](https://github.com/lasso-security/mcp-gateway).** A plugin gateway with secret masking, PII checks, and a
  reputation scanner that blocks servers scoring below 30. Prompt-injection checks go through Lasso's API plugin. MIT. Pick it for reputation scores.
- **[Invariant Gateway](https://github.com/invariantlabs-ai/invariant-gateway).** A proxy for LLM and MCP traffic that traces it to
  Invariant Explorer, with guardrails set per project there. Apache-2.0. Pick it for tracing and a policy language.
- **[IBM ContextForge](https://github.com/IBM/mcp-context-forge).** A gateway and registry for MCP, A2A and REST with discovery, auth,
  rate limits and plugins. Apache-2.0. Pick it for a gateway across an organisation.

## Where IntentShield stands

**Pick IntentShield when** you use MCP servers whose tool descriptions and results you do not trust, and want checks that run on
your machine with no key, plus one conservative layer for shell commands (`--builtin-tools`, opt-in). **Pick another
tool when** you need wider infrastructure and database rules than our opt-in pack of asks, Windows, custom rules,
or hooks for more than its four harnesses (Claude Code, Codex CLI, Cursor, Gemini CLI).

| Capability | Compared with | IntentShield |
|---|---|---|
| Rule breadth for shell and git | cc-safety-net, dcg | behind |
| Terraform, AWS, gcloud and Azure rules (ours: opt-in, ask only) | cc-safety-net | level |
| kubectl, docker and SQL client rules (ours: opt-in, ask only) | cc-safety-net | ahead |
| Packs for backup, storage, DNS, CI, secrets and ansible (ours asks) | dcg | behind |
| Harnesses (it has hooks for 4) and Windows | cc-safety-net, dcg | behind |
| Harnesses (it has hooks for 4) | ai-guardian | behind |
| Harnesses with a hook (4 against 1) | Prempti | ahead |
| Windows | Prempti | behind |
| Log-only mode for the hooks (TracineHQ's keeps trust-root denies) | TracineHQ, Prempti | level |
| Decision log | Doberman | level |
| Custom rules | cc-safety-net | behind |
| Hook speed (about 70 ms per event) | dcg | behind |
| Checks on MCP calls: argument provenance, description pinning, result checks (their pages name none) | cc-safety-net, dcg | ahead |
| Description pinning and rug-pull checks (its page does not claim them) | Doberman | ahead |
| Hook plus proxy plus a taint record of untrusted values | Doberman | level |
| Policy file | Doberman | behind |
| Log-only mode for the proxy, hash-chained audit log, number of harnesses | Belay | behind |
| Description pinning and argument provenance (its page names response scanning) | Belay | ahead |
| Allow once, and an allow list (ours relaxes an ask, never a refusal) | dcg | behind |
| A crashed hook or malformed input is refused by a default launcher (dcg allows it with a warning unless `general.fail_closed` is set) | dcg | ahead |
| Injection and poisoning checks with no key and no service | Snyk agent-scan, Lasso | ahead |
| Checks of tool text with no key (its YARA rules) | Cisco mcp-scanner | level |
| Fail-closed launcher and documented verdict handling per harness | ai-guardian | ahead |
| Offline scan with no key, SARIF output | mcp-audit-scanner, Belay | level |
| Cross-server capability combinations (ours: three roles in one client, with its evidence; theirs: capability tags, 7 pair rules) | mcp-audit-scanner | level |
| Config-entry checks (its page also lists missing auth and typosquats) | mcp-audit-scanner | behind |
| Clients a scan reads (7 against 14) | Snyk agent-scan | behind |
| `check` on one command: verdict, reason, JSON | dcg | level |
| `check` shows no rule id or parsed steps | dcg | behind |
| Signed releases, tracing, reputation scores, server-code analysis | dcg, TracineHQ, Invariant, Lasso, Cisco | behind |
| Scale, deployment options, community | ContextForge | behind |

IntentShield's own limits are in [rules.md](rules.md#known-limits) and [SECURITY.md](../SECURITY.md).
