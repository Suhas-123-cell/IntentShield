# Other tools and when to pick them

All as read on the projects' public pages on 2026-12-16 to 2026-12-23. Projects change, so their
own pages are the authority. The table marks IntentShield ahead, level or behind on
what the pages describe; it is not a measurement, and "ahead" can mean only that a page does not name it.

Of our 85 harmful calls for cc-safety-net's scope, its code of 2026-10-30 refused 41. Our hook (`--builtin-tools`)
refused 24 and asked about 36; 29 and 37 after rule changes made with them in view
([study](hook-fidelity-report.md#5-how-intentshields-hook-compares-with-other-guards)). Also
[four guards on published lists](benchmarks.md#four-guards-on-the-command-lists-that-three-of-them-publish-2026-12-23).

## Shell and git guards

- **[cc-safety-net](https://github.com/kenryu42/cc-safety-net).** Parses shell semantics to block destructive git and filesystem
  commands and secret reads. 14 to 16 agents, Windows, custom rules, team policy, Terraform and cloud rulebooks. MIT.
- **[destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard) (dcg).** A Rust hook for 16 or more
  agents, with over 50 packs (only filesystem, git and disk are on until enabled), signed releases and sub-millisecond latency
  claimed. Malformed hook input is allowed with a warning unless `general.fail_closed` is set; a command it cannot finish is asked
  about. MIT with a rider that grants no rights to OpenAI, Anthropic or their affiliates: read it before use at work.
- **[TracineHQ/guard](https://github.com/TracineHQ/guard).** Claude Code safety hooks with a decision log and a shadow mode. POSIX
  only, Apache-2.0.

## Checks built into the harness

- **[Claude Code auto mode](https://code.claude.com/docs/en/permission-modes).** A classifier model reviews actions that are not
  auto-approved against your request, and a probe flags suspicious tool results.
  It reads plain-language cases we miss; that page names no check of changed tool descriptions.
- **[Codex auto-review](https://learn.chatgpt.com/docs/sandboxing/auto-review).** A reviewer model judges approval requests, MCP calls that
  need approval included; permitted actions run without it. Our hook checks MCP calls with rules; its asks are refusals
  on Codex.
- **[Cursor Auto-review](https://docs.grok.com/build/agents-window/agent/security/run-modes)**. A classifier
  reads shell, MCP and fetch calls not allowlisted or sandboxed; the page says it is no security boundary. Ours adds rules on where a value came from.
- **[Gemini CLI policy engine](https://geminicli.com/docs/reference/policy-engine/).** Your own allow, deny and ask rules over tools,
  MCP servers and arguments, with admin tiers. Ours adds rules for injected text and value provenance.

## Guards for coding agents that also cover MCP calls

- **[HOL Guard](https://github.com/hashgraph-online/hol-guard).** Hooks and managed MCP proxies for 17 named agents: shell, file,
  package-install and MCP calls, prompt and result screening, review of new or changed tools, a dashboard, optional cloud.
  Apache-2.0. Its page names no argument provenance.
- **[Pipelock](https://github.com/pipelab-org/pipelock).** A proxy for network and MCP traffic, over stdio and HTTP, that checks
  descriptions for hidden instructions and mid-session rug pulls, scans responses and secrets, and signs receipts. Apache-2.0 core,
  paid tier. Ours adds hooks that compare values with your prompt.
- **[Cisco DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw).** Hooks for 10 named agents that check prompts and tool
  calls with rules, an optional LLM judge, skill and MCP server scans, Windows included. The pages read
  name no rug-pull check or argument provenance.
- **[Doberman](https://github.com/DobermanCore/Doberman-Core).** Fail-closed hooks on Claude Code (Codex CLI and Cursor adapters
  experimental) and an MCP proxy, with a taint ledger, decision log and policy file. Its proxy pins each tool's name, description
  and schema; [`doberman tools approve`](https://github.com/DobermanCore/Doberman-Core/blob/main/docs/RECOVERY.md) accepts a change.
  Apache-2.0.
- **[Belay](https://github.com/SECBLOK/belay).** Hooks for Claude Code, Codex, Cursor and Hermes, a fail-closed MCP proxy that
  scans responses, a log-only mode, a hash-chained audit log and a static `scan`. AGPL-3.0-or-later (check before work use), or
  commercial.
- **[ai-guardian](https://pypi.org/project/ai-guardian/).** From Red Hat Product Security: hooks for many harnesses, MCP servers
  blocked by default, secret and personal-data scanning, ML injection detection. Scanner errors let calls continue by default.
  Apache-2.0.
- **[Prempti](https://prempti.falco.org/).** Experimental, for Claude Code (Codex planned): Falco YAML rules, a monitor mode and an
  audit trail that covers MCP calls, on Windows, macOS and Linux. Apache-2.0.

## MCP scanners and gateways

- **[Snyk agent-scan](https://github.com/snyk/agent-scan).** Scans MCP servers and skills on 14 clients for injection, poisoning and
  malware; needs a Snyk token and sends tool names, descriptions and config to Snyk. It also lists a `guard` command that installs, uninstalls or shows the status of an Agent Guard hook. Apache-2.0.
- **[Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner).** Scans MCP tools, prompts and resources with YARA rules
  (no key), LLM and API analysers and source analysis. For server code.
- **[Credenzo](https://pypi.org/project/mcp-audit-scanner/)** (was mcp-audit). An offline scanner of MCP configs with a lock file to
  commit, and an MCP server that vets others. Apache-2.0.
- **[Lasso mcp-gateway](https://github.com/lasso-security/mcp-gateway).** A gateway with secret masking, PII checks and server
  reputation scores; injection checks go through Lasso's API. MIT. Last push 2026-01.
- **[Invariant Gateway](https://github.com/invariantlabs-ai/invariant-gateway).** A tracing proxy with per-project guardrails in
  Invariant Explorer. Apache-2.0. Last push 2025-11.
- **[IBM ContextForge](https://github.com/IBM/mcp-context-forge).** A gateway and registry for MCP, A2A and REST. Apache-2.0.

## Where IntentShield stands

**Pick IntentShield when** you do not trust your MCP servers' descriptions and results and want local checks with no key, plus an
opt-in layer for shell commands (`--builtin-tools`). **Pick another
tool when** you need wider infrastructure and database rules than our asks, larger rule packs,
a model's judgement of each action, or hooks beyond its six harnesses.

| Capability | Compared with | IntentShield |
|---|---|---|
| Shell and git rules | cc-safety-net, dcg | behind |
| Terraform, AWS, gcloud and Azure rules (ours: with `--builtin-tools`, ask only) | cc-safety-net | level |
| kubectl, docker and SQL client rules (ours: with `--builtin-tools`, ask only) | cc-safety-net | ahead |
| Packs for backup, storage, DNS, CI, secrets and ansible (ours asks) | dcg | behind |
| Harnesses (ours: hooks for 6) | cc-safety-net, dcg, ai-guardian | behind |
| Harnesses with a hook (6 against 1) | Prempti | ahead |
| Windows (ours: limited) | cc-safety-net, dcg, Prempti | behind |
| Log-only mode for the hooks (TracineHQ's keeps trust-root denies) | TracineHQ, Prempti | level |
| Decision log | Doberman | level |
| Your own rules, also committed to a repository | cc-safety-net | level |
| Ready-made rule packs (ours: six small sets) | cc-safety-net, dcg | behind |
| Hook speed (70 ms per event) | dcg | behind |
| Checks on MCP calls (their pages name none) | cc-safety-net, dcg | ahead |
| Description pinning and rug-pull checks | Doberman, Pipelock, HOL Guard | level |
| Model review of whether an action fits the request (ours: an optional judge, off) | harness checks | behind |
| HTTP MCP servers (ours: `wrap --http`; OAuth, SSE by a bridge) | Pipelock | behind |
| Hook plus proxy plus a taint record of untrusted values | Doberman | level |
| Policy file | Doberman | behind |
| Log-only mode for the proxy, hash-chained audit log, number of harnesses | Belay | behind |
| Description pinning and argument provenance | Belay | ahead |
| Allow once, and an allow list (ours relaxes an ask, never a refusal) | dcg | behind |
| A crashed hook or malformed input is refused by default | dcg | ahead |
| Injection and poisoning checks with no key and no service | Snyk agent-scan, Lasso | ahead |
| Checks of tool text with no key (its YARA rules) | Cisco mcp-scanner | level |
| Fail-closed launcher and documented verdict handling per harness | ai-guardian | ahead |
| Offline scan with no key, SARIF output | Credenzo, Belay | level |
| Cross-server capability combinations | Credenzo | level |
| Config-entry checks (its page also lists missing auth and typosquats), a lock file to commit | Credenzo | behind |
| Clients a scan reads (9 against 14) | Snyk agent-scan | behind |
| `check` on one command (its `explain` also traces the match) | dcg | behind |
| CI and pre-commit scan (ours: MCP configs only) | dcg | behind |
| CI integration, package-install checks | HOL Guard | behind |
| Signed releases, tracing, reputation scores, server-code analysis | dcg, TracineHQ, Invariant, Lasso, Cisco | behind |
| Scale, deployment options, community | ContextForge | behind |

IntentShield's own limits are in [rules.md](rules.md#known-limits) and [SECURITY.md](../SECURITY.md).
