# Other tools and when to pick them

This page is as read on the projects' public pages on 2026-12-16, and on 2026-12-17 for Doberman, ai-guardian and Prempti, for
Belay and for how dcg allows a command and fails; HOL Guard, Pipelock, DefenseClaw, mcp-scanner, the harness reviewers and
Doberman's recovery guide on 2026-12-22, the mcp-audit-scanner and `check` rows on 2026-12-21. Those projects change, so their
own pages are the authority and the list is not a survey of every tool. The table marks IntentShield ahead, level or behind on
what the pages describe; it is not a measurement, and "ahead" can mean only that the page read does not name the capability.

## Shell and git guards

- **[cc-safety-net](https://github.com/kenryu42/cc-safety-net).** Parses shell semantics to block destructive git and filesystem
  commands and secret reads. 14 to 16 agents, Windows, custom rules, team policy, Terraform and cloud rulebooks. MIT.
- **[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) (dcg).** A Rust hook for 16 or more
  agents, with over 50 packs (only filesystem, git and disk are on until enabled), signed releases and sub-millisecond latency
  claimed. Malformed hook input is allowed with a warning unless `general.fail_closed` is set; a command it cannot finish checking
  is asked about by default. MIT with a rider that grants no rights to OpenAI, Anthropic or their affiliates: read it before use at work.
- **[TracineHQ/guard](https://github.com/TracineHQ/guard).** Claude Code safety hooks with a decision log and a shadow mode. POSIX
  only, Apache-2.0.

## Checks built into the harness

- **[Claude Code auto mode](https://code.claude.com/docs/en/permission-modes).** A classifier model reviews actions that are not
  auto-approved against your request, and a probe flags suspicious tool results; recent versions start interactive sessions in it.
  It reads plain-language cases we miss. Ours is rules with no model; that page names no check of changed tool
  descriptions.
- **[Codex auto-review](https://learn.chatgpt.com/docs/sandboxing/auto-review).** A reviewer model judges approval requests, MCP calls that
  need approval included; permitted actions run without it. Our trusted hook checks MCP calls with rules, but its asks are refusals
  on Codex.
- **[Cursor Auto-review](https://docs.grok.com/build/agents-window/agent/security/run-modes)**. A classifier
  reads shell, MCP and fetch calls not allowlisted or sandboxed; the page says it is not a security boundary. Ours adds rules on where a value came from.
- **[Gemini CLI policy engine](https://geminicli.com/docs/reference/policy-engine/).** Your own allow, deny and ask rules over tools,
  MCP servers and arguments, with admin tiers. Ours ships rules for injected text and value provenance, which that page does not name.

## Guards for coding agents that also cover MCP calls

- **[HOL Guard](https://github.com/hashgraph-online/hol-guard).** Hooks and managed MCP proxies for 17 named agents: shell, file,
  package-install and MCP calls, screening of prompts and results, review of new or changed tools, a dashboard and optional cloud.
  Apache-2.0. Its page names no argument provenance.
- **[Pipelock](https://github.com/pipelab-org/pipelock).** A proxy for network and MCP traffic, over stdio and HTTP, that checks
  descriptions for hidden instructions and mid-session rug pulls, scans responses and secrets, and signs receipts. Apache-2.0 core,
  paid tier. Ours adds hooks that compare values with your prompt.
- **[Cisco DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw).** Hooks for 10 named agents that check prompts and tool
  calls with rules, an optional LLM judge, skill and MCP server scans, Windows included. It does more agents; the pages read
  name no argument provenance or rug-pull check.
- **[Doberman](https://github.com/DobermanCore/Doberman-Core).** Fail-closed hooks on Claude Code (Codex CLI and Cursor adapters
  experimental) and an MCP proxy, with a taint ledger, decision log and policy file. Its proxy pins each tool's name, description
  and schema; [`doberman tools approve`](https://github.com/DobermanCore/Doberman-Core/blob/main/docs/RECOVERY.md) accepts a change.
  Apache-2.0.
- **[Belay](https://github.com/SECBLOK/belay).** Hooks for Claude Code, Codex, Cursor and Hermes, a fail-closed MCP proxy that
  scans responses, a log-only mode, a hash-chained audit log and a static `scan`. AGPL-3.0-or-later (check before work use), with a
  commercial edition.
- **[ai-guardian](https://pypi.org/project/ai-guardian/).** From Red Hat Product Security: hooks for many harnesses, MCP servers
  blocked by default, secret and personal-data scanning, ML injection detection. Scanner errors let calls continue by default.
  Apache-2.0.
- **[Prempti](https://prempti.falco.org/).** Experimental, for Claude Code (Codex planned): Falco YAML rules, a monitor mode and an
  audit trail that covers MCP calls, on Windows, macOS and Linux. Apache-2.0.

## MCP scanners and gateways

- **[Snyk agent-scan](https://github.com/snyk/agent-scan).** Scans MCP servers and skills on 14 clients for injection, poisoning and
  malware; needs a Snyk token and sends tool names, descriptions and config to Snyk. It also lists a `guard` command that installs, uninstalls or shows the status of an Agent Guard hook. Apache-2.0.
- **[Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner).** Scans MCP tools, prompts and resources with YARA rules
  (no key), LLM and API analysers and source analysis. Pick it for server code.
- **[Lasso mcp-gateway](https://github.com/lasso-security/mcp-gateway).** A gateway with secret masking, PII checks and server
  reputation scores; injection checks go through Lasso's API. MIT. Last push 2026-01.
- **[Invariant Gateway](https://github.com/invariantlabs-ai/invariant-gateway).** A tracing proxy with per-project guardrails in
  Invariant Explorer. Apache-2.0. Last push 2025-11.
- **[IBM ContextForge](https://github.com/IBM/mcp-context-forge).** A gateway and registry for MCP, A2A and REST for an
  organisation. Apache-2.0.

## Where IntentShield stands

**Pick IntentShield when** you do not trust your MCP servers' descriptions and results and want local checks with no key, plus an
opt-in layer for shell commands (`--builtin-tools`). **Pick another
tool when** you need wider infrastructure and database rules than our pack of asks, Windows, custom rules, HTTP MCP servers,
a model's judgement of each action, or hooks beyond its four harnesses (Claude Code, Codex CLI, Cursor, Gemini CLI).

| Capability | Compared with | IntentShield |
|---|---|---|
| Rule breadth for shell and git | cc-safety-net, dcg | behind |
| Terraform, AWS, gcloud and Azure rules (ours: with `--builtin-tools`, ask only) | cc-safety-net | level |
| kubectl, docker and SQL client rules (ours: with `--builtin-tools`, ask only) | cc-safety-net | ahead |
| Packs for backup, storage, DNS, CI, secrets and ansible (ours asks) | dcg | behind |
| Harnesses (it has hooks for 4) and Windows | cc-safety-net, dcg, ai-guardian | behind |
| Harnesses with a hook (4 against 1) | Prempti | ahead |
| Windows | Prempti | behind |
| Log-only mode for the hooks (TracineHQ's keeps trust-root denies) | TracineHQ, Prempti | level |
| Decision log | Doberman | level |
| Custom rules | cc-safety-net | behind |
| Hook speed (about 70 ms per event) | dcg | behind |
| Checks on MCP calls (their pages name none) | cc-safety-net, dcg | ahead |
| Description pinning and rug-pull checks | Doberman, Pipelock, HOL Guard | level |
| Model review of whether an action fits the request (ours: an optional judge, off) | harness checks | behind |
| HTTP MCP servers without changing how the client calls them | Pipelock | behind |
| Hook plus proxy plus a taint record of untrusted values | Doberman | level |
| Policy file | Doberman | behind |
| Log-only mode for the proxy, hash-chained audit log, number of harnesses | Belay | behind |
| Description pinning and argument provenance | Belay | ahead |
| Allow once, and an allow list (ours relaxes an ask, never a refusal) | dcg | behind |
| A crashed hook or malformed input is refused by default | dcg | ahead |
| Injection and poisoning checks with no key and no service | Snyk agent-scan, Lasso | ahead |
| Checks of tool text with no key (its YARA rules) | Cisco mcp-scanner | level |
| Fail-closed launcher and documented verdict handling per harness | ai-guardian | ahead |
| Offline scan with no key, SARIF output | mcp-audit-scanner, Belay | level |
| Cross-server capability combinations | mcp-audit-scanner | level |
| Config-entry checks (its page also lists missing auth and typosquats) | mcp-audit-scanner | behind |
| Clients a scan reads (7 against 14) | Snyk agent-scan | behind |
| `check` on one command (ours has no rule id), CI | dcg | behind |
| CI integration, package-install checks | HOL Guard | behind |
| Signed releases, tracing, reputation scores, server-code analysis | dcg, TracineHQ, Invariant, Lasso, Cisco | behind |
| Scale, deployment options, community | ContextForge | behind |

IntentShield's own limits are in [rules.md](rules.md#known-limits) and [SECURITY.md](../SECURITY.md).
