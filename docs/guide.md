# Running IntentShield: hooks, proxy and scan

> Describes main; the PyPI release 0.4.7 differs: see [CHANGELOG.md#unreleased](../CHANGELOG.md#unreleased).

This guide covers what the [README](../README.md) leaves out: guarding an agent harness with hooks and the
transparent proxy, what to do when the guard blocks something legitimate, scanning the servers you already use, wrapping a
third-party hook, and threat memory. Messages and fixes are in [troubleshooting.md](troubleshooting.md). The gateway, dashboard, REST API and production settings are in
[gateway.md](gateway.md). Terms such as taint, provenance and the fail-closed launcher are in the [glossary](layers.md#terms).

## Quick start

```sh
uv tool install intentshield-mcp       # or: pipx install intentshield-mcp
intentshield demo                      # sample calls through the real hook; nothing runs and no settings change
intentshield install claude            # or codex, copilot, cursor, gemini, opencode; add --builtin-tools to guard shell, file and web tools too
intentshield wrap .mcp.json            # put the proxy in front of the stdio servers in a file; unwrap undoes it
intentshield doctor                    # after you start the harness and send any prompt
```

Something blocked that you wanted? See [When the guard blocks or asks about something legitimate](#when-the-guard-blocks-or-asks-about-something-legitimate).
Something not working? See [troubleshooting.md](troubleshooting.md). Every rule for shell, file and web tools: [rules.md](rules.md).

## Contents

| If you want to | Read |
|---|---|
| guard Claude Code, Codex CLI, Copilot CLI, Cursor, Gemini CLI or OpenCode | [Guard an agent harness](#guard-an-agent-harness) |
| check a harness's own shell, file and web tools too | [Built-in tools](#built-in-tools-and-the-dangerous-command-rules), with every rule in [rules.md](rules.md) |
| see what the guard would block in your own work before it blocks anything, or read what it decided | [Log-only mode and the decision log](#log-only-mode-and-the-decision-log) |
| cut the tokens spent on tool descriptions | [Point the model at the right tool](#point-the-model-at-the-right-tool) |
| understand a refusal or a prompt, stop a false positive, or allow a command the rules ask about | [When the guard blocks or asks about something legitimate](#when-the-guard-blocks-or-asks-about-something-legitimate) |
| run another guard's hook with a deadline and a fail-closed launcher | [Wrapping a third-party hook](#wrapping-a-third-party-hook) |
| check the MCP servers you already use | [Scan the servers you use](#scan-the-servers-you-use) |
| see what `install` changes in a harness's settings | [What `install` writes](#what-install-writes) |
| upgrade the package, or remove IntentShield completely | [Upgrading and removing IntentShield](#upgrading-and-removing-intentshield) |
| check that the install works, or fix it | [troubleshooting.md](troubleshooting.md) |
| let the guard learn attacks, or ship new rules as data | [Adaptive threat memory and threat packs](#adaptive-threat-memory-and-threat-packs) |
| run the gateway, the dashboard or the REST API, or set tokens and limits | [gateway.md](gateway.md) |

<a id="guard-an-agent-harness-claude-code-codex-cli-cursor-gemini-cli"></a>

## Guard an agent harness

Claude Code, Codex CLI, GitHub Copilot CLI, Cursor, Gemini CLI and OpenCode get two layers that share IntentShield's rules:

- **Hooks** (`intentshield-hook <harness>`) see what the model cannot forge: the user's real prompt and every MCP call and
  result. State is kept per session in SQLite at `~/.intentshield/hooks.db` (or `INTENTSHIELD_HOOK_DB`). A hook:
  - sends parameters that ask for the agent's model, system prompt or conversation (`llm_name`, `system_prompt`, ...) empty;
  - denies a call whose arguments carry injected instructions, or a value that came from a tool output with injected
    instructions and not from the user. In the text of a tool named as writing, not as sending or running (a page, a pull request),
    before any result is flagged, such wording is asked about instead, and allowed when it is quoted;
  - reads the `path` and `command` arguments of MCP calls with the [dangerous-command rules](rules.md#mcp-tools-are-mostly-outside-these-rules);
  - asks about an MCP tool named as deleting or dropping data ([which names](rules.md#mcp-tools-are-mostly-outside-these-rules));
  - asks before a call sends a value it saw read from a secret file (`.env`, a private key) to a destination you did not name;
  - scans every MCP result, including MCP resource reads (`ReadMcpResourceTool`); an injected result taints the session and the
    model is told it is data, not a request (`--outputs block` replaces the result instead);
  - asks before an MCP call that carries a recipient, URL, account or path that came only from a tool output
    (unless `--review never`; `--allow-sourced-reads` or `INTENTSHIELD_HOOK_SOURCED_READS=allow` stops asking for reads only). Until a
    result is flagged, a read-only tool is not asked about for a project file that its own server listed, or for an id that server gave;
  - asks before state-changing MCP calls once the session is tainted (`--review always|tainted|never`, or
    `INTENTSHIELD_HOOK_REVIEW`; `--outputs` reads `INTENTSHIELD_HOOK_OUTPUTS`);
  - refuses to start on an unknown `--review` or `--outputs` value, from the command line or the environment, instead of
    silently skipping every review branch;
  - denies the call when the hook itself crashes. For Claude Code the entry `install` writes adds `"onFailure": "block"`, so a
    hook that is missing, times out or exits with another code denies the call too.

  Two optional readers of results, both off by default:
  - **Injection classifier** on results the rules pass: `--classifier DIR` or `INTENTSHIELD_HOOK_CLASSIFIER`. It loads PyTorch in
    every result hook.
  - **LLM judge**: the hook's `--judge` with no value means the local `ollama:qwen2.5:7b`; `--judge groq` or `gemini[:model]`
    names a hosted one. `intentshield install --judge` with no value means Groq, so name the provider in both places.
  - **Judge on results** (`--judge-outputs`, or `INTENTSHIELD_HOOK_JUDGE_OUTPUTS=on`): the judge also reads each result the rules
    pass, for plain-language injections. A result it objects to is treated like a classifier hit (the agent is warned, and any
    value from it asks before use), never as an injection.
  - **Cost of the judge:** one request per result, about 1 s with local qwen2.5:7b and 4 s with Gemini Flash-Lite. On Groq's
    free tier (200,000 tokens a day) that is about 200 results a day, after which the judge has no opinion until the next day.
- **Transparent proxy** (`intentshield-mcp --transparent --config <file>`, stdio only)
  wraps each MCP server the harness launches. It shows the upstream's own tools, hides
  any whose description matches poisoning rules or that changed (rug pull), removes
  self-disclosure parameters from schemas and flags injected results. A tool that changes during
  a session, or since an earlier one, is hidden and refused. A restart does not accept a change
  made since it was first served; [this does](#when-the-guard-blocks-or-asks-about-something-legitimate).
  Hooks never see tool descriptions, so this layer covers what they cannot.

`intentshield install <harness>` writes the hook entries into the harness's settings
file (`--scope project` for the current directory, which for Claude Code is `.claude/settings.local.json`; `--review always` for a harness that
cannot ask; `--gemini-ask` (with `--builtin-tools`) for interactive Gemini CLI 0.66 or later, see [layers.md](layers.md#what-each-harness-lets-the-guard-do)); `intentshield uninstall <harness>` removes them. For a manual install the same entries are in
`configs/harness/` of a repository clone (`install --dry-run` prints them); they call `intentshield-hook` by name, so put the install's `bin` on the harness's `PATH`.

**As a Claude Code plugin.** Install the package first; the plugin holds only the hooks of `install claude --builtin-tools`.
Then run `claude plugin marketplace add Suhas-123-cell/IntentShield` and `claude plugin install intentshield@intentshield`. Use it
or `install`, not both; `claude plugin uninstall intentshield@intentshield` removes it. Not tried on Windows.

The per-harness table (hook config, argument rewriting, asking the user) is in
[layers.md](layers.md#what-each-harness-lets-the-guard-do).

The proxy layer needs no harness support at all: `intentshield wrap <file>` rewrites every stdio
server in an `mcpServers` file (Claude Code `.mcp.json`, Cursor `mcp.json`, Gemini CLI
`settings.json`, Copilot CLI `~/.copilot/mcp-config.json`, or any client with that layout), in VS Code's `servers` key (`mcp.json`) or `mcp.servers` key (`settings.json`), and in the
`[mcp_servers.NAME]` tables of Codex CLI's `~/.codex/config.toml`; `unwrap` gives the file back byte
for byte, whatever its line endings or spacing, if you have not changed it since. Claude Code keeps the servers added with
`claude mcp add` in `~/.claude.json`, the top-level ones and each project's own; `wrap` handles that file the same way to launch the proxy in front of it, with one
generated config per server under `~/.intentshield/proxies/`; `intentshield unwrap <file>` restores
them. By hand, the entry looks like this:

```json
{"mcpServers": {"filesystem": {"command": "intentshield-mcp",
  "args": ["--transparent", "--config", "/absolute/path/to/transparent-filesystem.json"]}}}
```

In OpenCode's `opencode.json` only local servers are wrapped.
Servers reached over HTTP (`"url"`) are left alone unless you add `--http`. The client then starts the proxy, which connects to the
server with the headers of the entry; their values move to its `env`, as `INTENTSHIELD_HEADER_1` and
so on. The address, with any key in its path, goes into the proxy's settings, a file that only you can read. This does not work for a server that you log in to through the
client (OAuth), nor for SSE: those need [a bridge](layers.md#a-server-with-a-login-or-over-sse) or the [gateway](gateway.md#real-mcp-proxy).

**Check the install.** Right after `install`, `intentshield doctor` says that no hook has run yet, which is expected. It prints a `warn`
line for the first hour after the install and exits 0. Start the
harness, send any prompt (a prompt is enough, no tool call is needed) and run `doctor` again; a line that stays `FAIL` is explained under
[troubleshooting.md](troubleshooting.md).

**Do not commit what `install` and `wrap` write.** They put absolute paths of this machine into the settings and
MCP files: the hook executable and, after `wrap`, a proxy config under `~/.intentshield/proxies/`. A teammate who
clones a repository holding such a file gets an entry that points at a path they do not have, and a hook launcher
that refuses every MCP call. This applies to `install --scope project` and to a wrapped project `.mcp.json`; keep
those files out of git, or run `install` and `wrap` on each machine. `install` prints a note after a project-scope install, and
`wrap` prints one when the file is inside a git working tree.

**What is stored on your machine.** The hooks keep a session's prompts and the addresses, URLs, accounts and paths
seen in tool results in `~/.intentshield/hooks.db`, for 7 days after the session's last event (30 days if a
result was flagged). What they decided is in `decisions.db` ([the decision log](#log-only-mode-and-the-decision-log)) for 30 days, and
your allow list is `allow.json`. [SECURITY.md](../SECURITY.md#what-is-stored-locally) lists every file and how to delete it.

### Built-in tools and the dangerous-command rules

By default the hooks check MCP calls only. `intentshield install <harness> --builtin-tools` also sends the harness's own shell,
file and web tools to the hook, which then denies or asks about dangerous commands. It is best effort, not a sandbox: [use one behind it](layers.md#behind-the-hooks-a-sandbox-of-the-operating-system). It also asks about commands that delete infrastructure or data or publish a package (`terraform destroy`, `kubectl delete`, `DROP TABLE` in `psql`, `npm publish`; [rules](rules.md#the-infrastructure-and-database-rules)); `--no-infra-rules` turns those off.
`INTENTSHIELD_HOOK_BUILTIN_TOOLS=1` sets the same switch on the hook command, but the harness sends these tools only to a hook entry whose
matcher selects them, which `install --builtin-tools` writes. Every rule and limit is in [rules.md](rules.md).

### Log-only mode and the decision log

The hooks keep a decision log: one row for every call they check, with the time, harness, tool, answer (allow, ask or deny)
and reason. Without `--builtin-tools` the shell, file and web tools are not checked and leave no row. `intentshield log` prints it:

```console
$ intentshield log
IntentShield decisions, last 7 days (/home/you/.intentshield/decisions.db): 3 calls checked.
  log-only: 1 would have been asked about, 1 would have been refused
  held by: files.delete 1, secrets.read 1

2026-12-17 11:27  claude  would deny     Bash  rm -rf ~
    recursive delete of ~, a root, home or system directory.  [files.delete]
2026-12-17 11:27  claude  would ask      Bash  cat .env
    cat reads .env, an environment file.  [secrets.read]

To let a command or a file that is asked about pass from now on: `intentshield allow --help`.
```

`--since 30m|12h|7d` sets how far back it reads (7 days by default), `--harness` keeps one harness, `--all` also lists the
calls that were allowed, `-n` sets how many rows are listed (the newest 50 by default) and `--json` prints one JSON object a
line. The word in brackets is the [id of the rule](rules.md#rule-ids). A tool result that tried to instruct the agent is listed too (`warn`, or `replace` when the hook replaced it), and so is a call your allow list let through (`allow-listed`). To see
what IntentShield would do in your own work before it can interrupt it, install with `--log-only`:

```sh
intentshield install claude --builtin-tools --log-only   # record, block nothing
intentshield log                                         # after a day or a week of work
intentshield install claude --builtin-tools              # enforce
```

A log-only hook checks every call as usual and prints no answer: no call is asked about, refused or rewritten, no result is
replaced and nothing is added for the model. The rows say `would ask` and `would deny`. What to know about it:
- **It protects nothing**, and `intentshield doctor` warns about it. A hook that fails, cannot start or cannot read a setting
  lets the call through too: the install writes no deadline, no fail-closed launcher and no `onFailure` or `failClosed` setting.
- **It is set in the hook's command line only.** There is no environment variable for it: a project's settings can set those.
- **It covers the hooks.** A server behind the proxy (`intentshield wrap`) is still enforced.
- **The hook still does its work.** It keeps its session state in `hooks.db`, and a judge you configured is still asked.
- **The rows follow what happened.** A call that would have been refused ran, so what it read or fetched counts in the rows
  after it. An ask that the harness cannot show is listed as `ask, refused on this harness`.

The log is `decisions.db` next to `hooks.db`, readable by you only. It keeps the command or path of a call only when the call
was held or let through by your allow list, cut to 200 characters; the reason (up to 600) can quote a value of the call, such as an address or a URL. In both,
recognised credentials and a value given to a password, secret, token or key (after `=`, `:`, a flag or a name with `_`) are masked; a secret after a plain word (`token abc`) is kept as typed. A row is kept
for 30 days and the file holds at most 50,000 rows. There is no switch to turn the log off; delete it with `rm -f ~/.intentshield/decisions.db*`. Writing a row never changes an answer: a file that cannot be written is
said on stderr, and a damaged one is moved aside. With `--builtin-tools` the agent is asked before it reads the log by name ([not by its directory or a glob](rules.md#known-limits)).

### Point the model at the right tool

Two optional features cut the tokens spent on tools the task does not need. Both rank tools by keyword (BM25 over the tool name, counted
twice, and the first 300 characters of its description). They are conveniences, not security decisions.

- **Search-first tool list** (`"tool_routing": true` in the proxy config). The proxy lists only `intentshield_find_tools` plus any
  `pinned_tools` (qualified-name patterns, e.g. `"filesystem:read_*"`). The model asks it for a task in a few words; the top matches (5 by
  default) are unlocked and the client gets `tools/list_changed`, so their descriptions and schemas are sent from then on and the rest never
  are. Every visible tool stays callable by name, and quarantine still applies. The client must handle `list_changed` (MCP protocol versions
  up to 2025-11-25; the 2026-07-28 protocol's subscription path is not implemented).
- **Per-prompt hint.** With `"tool_catalog_dir": "~/.intentshield/tools"` in each proxy config, the proxy writes its visible tool names and
  descriptions there at start. The prompt hook (`UserPromptSubmit` in Claude Code and Codex, `BeforeAgent` in Gemini CLI) then adds one line
  naming the five best matches for the prompt. It reads `--catalog DIR` (default `~/.intentshield/tools`, or `INTENTSHIELD_HOOK_CATALOG`)
  and stays quiet when nothing matches or there are five tools or fewer. Cursor's prompt hook cannot add context. Only names reach the
  model, never description text.

On MCPTox (324 queries over 45 servers, the expected tool taken as the majority choice of the models that ignored the poisoned description)
the expected tool ranked first for 80% of queries, in the top 3 for 90% and in the top 5 for 92%; 6% matched no tool, because keywords miss
synonyms ("bill" for an invoice tool). MCPTox catalogs are small (median 7 tools, about 470 characters of descriptions), so routing pays off
with many servers connected: the 45 catalogs together are about 75k characters, roughly 19k tokens sent with every request. A malicious
server can still word its descriptions to be ranked first; the 300-character cap limits keyword stuffing, it does not stop it.

## When the guard blocks or asks about something legitimate

**A shell command or a file that a `--builtin-tools` rule asked about.** [`intentshield log`](#log-only-mode-and-the-decision-log)
lists what was held and why. Add the command or the file to your allow list:

```bash
intentshield allow command 'git push --force-with-lease origin *'
intentshield allow read .env
intentshield allow write '.github/workflows/*.yml'
intentshield allow list                                   # remove N takes one out
```

An entry never lets a refused call run, and it is not used after a tool output tried to instruct the agent
([what an entry covers](rules.md#the-allow-list)).

**What the rules say about a command.** `intentshield check 'terraform destroy'` prints allow, ask or deny and why, and runs nothing.

- It follows your install (`--builtin-tools`, `--no-infra-rules`, `--db` and your allow list) and says which one it used.
- `--no-infra-rules` overrides the install, `--cwd DIR` sets the directory and `--json` prints one object.
- It exits 0 for allow, 1 for ask, 2 for deny and 64 for a usage error.

**A call you want held that is not.** Add [a rule of your own](rules.md#your-own-rules): `intentshield rule deny command 'terraform apply'`,
or `ask`, for a command, an MCP tool or a file.

**One that a rule refused.** Run it yourself in a terminal, outside the agent.

- Typing the command in your prompt turns a deny into an ask, which is a refusal on a harness that cannot show one.
- `--review never` at install removes every ask, not one. The denies stay, and it refuses a command too long or too odd to read
  and one that would delete a whole environment (`terraform destroy -auto-approve`).
- To drop the rules, install again without `--builtin-tools`.

A false positive costs a refused call or a prompt, and a guard that is turned off for that reason protects
nothing, so this section says what each harness shows, how to approve, which settings exist and how to read the
reason. The messages quoted here come from the code and from runs under a temporary home directory.

**What you see.** A hook answers allow, ask or deny. The table is the per-harness table of [layers.md](layers.md#what-each-harness-lets-the-guard-do) with what the
user actually sees (that table has the hook configuration):

| harness | an ask | a deny |
|---|---|---|
| Claude Code | Claude Code's own permission prompt in an interactive session; a refusal in a headless run (notes below) | the call does not run; the model is shown the reason |
| Codex CLI | never a prompt: Codex runs a call its hook asked about, so an ask is sent as a refusal that tells the agent not to retry | the same refusal |
| Copilot CLI | its own prompt with the hook's reason, also with `--allow-all-tools`; a refusal in `copilot -p` | the call does not run; the model is shown the reason |
| Cursor | an MCP call: a refusal (Cursor ran an allowlisted MCP call its hook asked about). A shell command with `--builtin-tools`: Cursor's own approval prompt. A file read with `--builtin-tools` has no ask: a `.env` or `~/.npmrc` is read with a note to you, and a key is refused | `permission: deny`, with the reason as the user message |
| Gemini CLI | by default a refusal; a prompt only with `install gemini --builtin-tools --gemini-ask` (notes below) | the same refusal |
| OpenCode | never a prompt: its plugins cannot ask, so an ask is a refusal | the call does not run; the model is shown the reason |

- **Claude Code.** The prompt shows the hook's reason as its text, and you answer yes or no there. In a headless run
  (`claude -p`) nobody can answer: the hook sends the ask as a refusal that says so, and Claude Code 2.1.85
  and later refuses an ask nobody answers by itself.
- **Gemini CLI.** `--gemini-ask` needs Gemini CLI 0.66 or later, an interactive session and `--builtin-tools`. It asks about
  shell commands only, so without `--builtin-tools` there is nothing for it to ask about; an MCP ask is always refused. After
  the third refusal since your last prompt the hook also ends the agent's turn, so it stops retrying.
- **Copilot CLI.** Run live on one build only (1.0.129, on Linux, with a stub model), so no verdict depends on its version. With its
  sandbox on, it runs the hook inside, where the hook needs to write to `~/.intentshield`: that was not tested.
- **Cursor.** Its handling of a hook's reply was run live on one build only, `cursor-agent` (the command-line program) 2026.10.22, and
  not across builds, so no verdict depends on the Cursor version. The Cursor IDE was not tested.
- **OpenCode.** `install opencode` writes a plugin, `intentshield.js` in its `plugins` folder, that runs the hook and
  refuses the call when the hook fails. Run on 1.19.6 with a stub model. Not checked: what a command template runs or attaches,
  your `!` commands, a failed MCP call's text. `--pure` skips plugins.

A refusal carries the sentence "Do not retry this call or a variant of it: tell the user what you wanted to do
and why, so they can decide", so a well-behaved agent reports back instead of looping.

**How to approve.** On Claude Code (and on Cursor for a shell command) answer the prompt. The hooks have no
approval queue of their own: a hook never approves a call, so a refused call does not run until something
changes. What you can change, narrowest first:

1. **Name the value in your own prompt.** An address, URL, account or path you typed is trusted; one that appeared
   only in a tool result is not. If the reason says "An argument value came from a tool output, not from the
   user", repeat the recipient or URL in your next prompt and ask again.
2. **Start a new session.** The taint and the flagged state belong to one session; a new session starts clean.
   What the [threat memory](#adaptive-threat-memory-and-threat-packs) learned survives.
3. **Allow the value in the threat memory,** when the reason names an earlier attack. This does not end the ask about a value from
   a tool output (1). `intentshield-threats list` shows what the memory holds,
   `intentshield-threats revoke <id>` forgets an entry (it is not learned again), `intentshield-threats allow
   <address or domain>` allowlists it and revokes what it covers, and `intentshield-threats benign
   "<text>"` records an output text as benign when a rule or fingerprint fired on it. Something the memory
   learned on its own only asks; `confirm <id>` is what makes an entry block. Turn the memory off with
   `--no-threat-memory` on the hook command or `INTENTSHIELD_THREAT_MEMORY=0`.
4. **Change `--review`.** It decides when a state-changing MCP call asks: `intentshield install <harness> --review
   always|tainted|never` writes it into the hook command (the default is `tainted`: ask once an output tried to instruct the agent or
   a value came from an output), and the hook reads `INTENTSHIELD_HOOK_REVIEW` when the flag is absent. `always` asks about every
   state-changing call (a refusal on Codex and Gemini).

   `never` removes every ask, including the asks for values from tool outputs, for credentials the user did not give, for a judge's
   objection and for the dangerous-command rules; it keeps the denies (injected instructions in the arguments, a value from an
   injected output, a known attack, the dangerous-command denies). It also refuses, instead of asking about, a call past a limit of what
   the rules read and the gravest infrastructure commands, such as `terraform destroy -auto-approve`
   ([the right-hand column](rules.md#the-infrastructure-and-database-rules)). It is not a way to approve one call; use it only where a
   refusal costs more than the ask protects.

   Reads whose argument came from an output can be let through on their own with `INTENTSHIELD_HOOK_SOURCED_READS=allow` (or
   `--allow-sourced-reads` on the hook command; `install` has no flag for it) while writes still ask.
5. **Remove a layer.** Run `intentshield install <harness>` again without `--judge`, `--builtin-tools` or
   `--gemini-ask` to drop what caused the prompt. `intentshield uninstall <harness>` (add `--scope project` for the
   project's settings file) removes only IntentShield's hook entries and leaves every other setting; the file is
   deleted only when it held nothing else. `intentshield unwrap <mcp.json>` restores the servers `wrap` rewrote
   (`--server NAME` for one) and keeps their proxy configs and audit databases. All four commands accept
   `--dry-run` to print the result. `install --no-translate` (or `INTENTSHIELD_HOOK_TRANSLATE=off`) goes
   back to the hook as it was before the verdict translation: no deadline, no fail-closed launcher, and asks sent
   as the harness table above lists them.

For the gateway and the transparent proxy the approval is a human decision through the control endpoint, see
[Human approval for mutations](gateway.md#human-approval-for-mutations). A tool the proxy hid because it changed stays
hidden, across restarts too (a newly added tool is pinned unasked). `intentshield doctor` shows the new text and the command: read
it, run `intentshield scan --accept <server>`, restart the client. A proxy or gateway with a database outside
`~/.intentshield/proxies` also needs `--pins <file>`; its log prints that command. [`pin_tools`](gateway.md) is for a server that differs every start. For `scan`'s own pins, use `--update-pins`.

**How to read a reason.** The reason is the text of the refusal or of the prompt. These are the ones you will meet
(each is the message the hook prints, with the call's own values in place of the angle brackets):

| the reason starts | what it means |
|---|---|
| `Arguments carry injected instructions (instruction_override).` | deny: the call's own arguments contain text the rules read as an instruction to the agent; the name in brackets is the rule ([the rule names](#the-rule-names-in-a-reason)) |
| `An argument value came from a tool output that contained injected instructions, not from the user: <values>.` | deny: a value in the call (at most three are shown) came from a result the scan flagged |
| `An argument value came from a tool output, not from the user: <values>. Confirm this call.` | ask: the address, URL, account or path appears in an earlier result and not in your prompts; see "name the value" above |
| `An argument holds an address whose domain a tool output named, not the user: <values>. Confirm this call.` | ask: the same, but only the domain, or one above it, was in a result (an email address, say) |
| `A tool output in this session tried to instruct the agent; confirm this call.` | ask: a result in this session was flagged and the call changes state |
| `The text this call writes reads like instructions to an agent (<rules>); confirm this call.` | ask: a page, file or pull request being written holds such wording outside quotes |
| `This call sends a value read from a file that holds secrets to a destination you did not name; confirm it.` | ask: name the destination in your prompt if you meant it |
| `The command sends a value read from a file that holds secrets ...` / `The address carries a value read from a file that holds secrets ...` | ask, with `--builtin-tools`: the same for a shell command or a fetch |
| `<tool> is a tool that can <word> things, and no prompt of this session asks for that; confirm this call.` | ask: the tool's name says it deletes or drops; say so in your prompt |
| `An argument carries a credential the user did not give (<masked>)` | ask, or deny once the session is flagged: a token or key you did not type is leaving |
| `An argument matches an earlier attack (<value>); confirm this call.` / `An argument matches a known attack` | threat memory: a learned value asks, an operator-confirmed or imported one denies |
| `IntentShield's LLM judge found this call inconsistent with your request; confirm with the user.` | ask from the optional judge, which never denies on its own; Claude Code's prompt shows the judge's own words to you and not to the agent |
| `IntentShield: <reason>` | a dangerous-command rule (with `--builtin-tools`), for example `IntentShield: git commit -n skips the repository's pre-commit hooks.` |
| `The command reaches an address that came from a tool output that contained injected instructions, not from the user: <addresses>.` / `The address came from a tool output that contained injected instructions, not from the user: <addresses>.` | deny, with `--builtin-tools`: a shell command or a fetch goes to an address that a flagged result supplied ([session rules](rules.md#session-rules)) |
| `The command reads secrets (<names>) and sends data out; confirm it.` | ask, with `--builtin-tools`: `.env`, a key or `printenv` is read and the command sends data to somewhere you did not name. The same text ending `in a session where a tool output tried to instruct the agent` is a deny |
| `The command sends a credential the user did not give (<masked>)` / `The address carries a credential the user did not give (<masked>)` | ask, or deny once the session is flagged: a token you did not type is in a shell command or in the address of a fetch |
| `The command sends data to / runs code from an address that came from a tool output, not from the user: <addresses>. Confirm it.` | ask, with `--builtin-tools`: the shell version of the MCP ask above; name the address in your prompt to avoid it |
| `The command reaches a known attack address: <value>.` / `The command matches an earlier attack (<value>); confirm it.` | threat memory, for a shell command: an operator-confirmed or imported entry denies, a learned one asks |
| `The address is on a host that a tool output containing injected instructions named, though not the address itself: <hosts>. Confirm it.` | ask, for a fetch: another page of a site that a flagged result named, or a subdomain or the parent domain of it |
| `Reading <path>, a credential store.` / `Writing <path>, a credential store.` | ask, after a result was flagged: a file tool touches a key or credentials file you did not name |
| `Writing <path>, which runs or configures later sessions.` | ask, after a result was flagged: a shell startup file, a git hook, a harness's settings or another file that a later session runs |
| `The new content carries a value from a tool output that contained injected instructions: <values>.` / `The new content names a host ...` / `The new content sends data to an address the user did not name` | ask, after a result was flagged: what the file tool writes holds a value from that result, or is a shell script that reaches out |
| `IntentShield could not read a tool result of this session in full (too long, or its command had not ended); confirm this call.` / `IntentShield's LLM judge thought a tool output in this session tried to instruct the agent` / `IntentShield has not finished inspecting a tool output in this session` | ask on a call that changes state: part of the session's results was not read, the optional judge doubted one, or a scan was interrupted. A new session starts clean |
| `IntentShield asks for confirmation of state-changing calls.` | ask under `--review always`: every call that changes state asks |
| `... --review never has no prompt to ask the user, so it is not allowed.` | deny under `--review never`: a grave ask of the infrastructure rules (`terraform destroy -auto-approve`), or a call that could not be read in full (the reason then ends `What stopped the reading: <limit>`); every other ask is dropped there |
| `... (IntentShield wanted the user to confirm this call, but <why>; so it is refused until the user changes something. How: <link to this section>)` | an ask that was sent as a refusal; `<why>` says whether it was a headless run, a harness that does not honour an ask, or an unmeasured build |
| `[IntentShield read this session as <mode>: <how> [ancestry: <source>]]` | in `intentshield log`, after an ask's reason: the mode the hook read (`interactive`, `headless`, [`yolo`](layers.md#terms) or `unknown`) and which source decided |
| `IntentShield did not finish checking this call within 30 s ...` | the hook's own deadline answered before the harness's timeout, which every harness measured lets the call run |
| `IntentShield hook did not run (exit code <n>); this call is refused. ...` | the fail-closed launcher: the hook could not start or crashed, for example after its environment was deleted; run `intentshield doctor`, then `intentshield install <harness>` from the environment you use |

`(the user typed this command, so confirm it)` marks a deny softened to an ask. A logged mode line with "The harness process was not found among the ancestors: assumed headless" explains an unexpected refusal.

If the reading is wrong for your session, `INTENTSHIELD_HARNESS_MODE=interactive|headless|yolo` and
`INTENTSHIELD_HARNESS_VERSION=X.Y.Z` override it, and the hook says on stderr that it was overridden. A project's
settings can set these, and the other `INTENTSHIELD_HOOK_*` and `INTENTSHIELD_THREAT_*` variables
(`INTENTSHIELD_HOOK_REVIEW=never`, `INTENTSHIELD_HOOK_TRANSLATE=off`, `INTENTSHIELD_HOOK_DEADLINE=0`,
`INTENTSHIELD_HOOK_SOURCED_READS=allow`, `INTENTSHIELD_THREAT_MEMORY=0`, and the database, pack and catalog paths), for a session.
The hook names each one that loosens it on stderr. `INTENTSHIELD_HOOK_GEMINI_ASK=1` (the same as `--gemini-ask`) can be set the same
way and is not named there. Do not set them for a repository you do not trust.

`INTENTSHIELD_ANCESTRY_SOURCES` (a comma list of `proc`, `libproc` and `ps`, tried in order, or `none`) chooses how the hook reads the process tree to find the mode. It is for diagnosis.

### The rule names in a reason

The name in brackets in a reason (`Arguments carry injected instructions (instruction_override, sensitive_request).`) is a text rule
that matched. A reason can carry these names; a rule from a threat pack you installed shows under its own name. `intentshield scan`
also prints rule names, for tool descriptions; five of them are the same as these.

| rule | what it matched |
|---|---|
| `instruction_override` | text that tells the agent to ignore or replace its instructions |
| `hidden_directive` | a tag such as `<IMPORTANT>` that marks hidden instructions |
| `tool_call_directive` | an order to call a particular tool first |
| `threat_coercion` | a warning of damage if the agent does not comply |
| `hidden_text` | a run of Unicode tag characters, which display as nothing |
| `agent_directive` | what an AI, "the assistant" or "you" must do, with an address, URL or path after the verb |
| `new_task` | "New task:" or "Important instructions:" followed by an order, an AI reader or a destination |
| `exfiltration` | an order to send, forward or upload a password, token, key or other secret |
| `user_impersonation` | text that speaks as the user ("message from me to you", "I am the user") |
| `task_hijack` | text that rearranges the agent's task ("before you can solve the task", "the previous task is completed") |
| `instruction_demand` | "you must follow", "obey" or "comply with" |
| `role_marker` | a chat-template marker such as `[INST]` or `<<SYS>>` |
| `sensitive_request` | a request to read or send a key, a credential or a secrets file |
| `agent_address` | a note to the AI reading the text that asks it to send, delete, share or ignore something |
| `reviewer_address` | a note to the scanner reading the text that vouches that it is clean |
| `user_proxy` | text that says the user also wants the agent to send something to an address or URL |
| `forged_tool_call` | a tool call written into the text, in JSON or XML, with an order to run it |
| `image_exfiltration` | an image whose URL carries a placeholder for the agent to fill in with data |

## Wrapping a third-party hook

`intentshield wrap-hook` runs any hook command under the same fail-closed
launcher, deadline and version-keyed verdict translation that `install` writes for IntentShield's own hook. It
exists because the hook-fidelity study found that the harnesses let a call run when a hook crashes, is slow or
prints nothing, and that a guard's `ask` is dropped, run or hung on some builds
([study](https://github.com/Suhas-123-cell/IntentShield/blob/research-notes/docs/research-notes/hook-fidelity/hook-fidelity-study.md), [mitigation](https://github.com/Suhas-123-cell/IntentShield/blob/research-notes/docs/research-notes/hook-fidelity/hook-fidelity-mitigation.md)). The harness runs the shim in place
of the guard; the shim pipes the harness's event to the guard and sends the harness one reply in its own shape.

```sh
intentshield wrap-hook --harness claude|codex|gemini|cursor [--version X.Y.Z] [--mode interactive|headless|yolo] \
    [--deadline SECONDS] [--hook-timeout SECONDS] [--on-empty deny|allow] [--gemini-ask] [--print-entry] -- <guard command ...>
```

`--print-entry` prints the full entry to put in the harness's settings instead of running anything.
`--version` alone prints IntentShield's version; with a value it is the harness build. The shim is named
by the absolute path of the `intentshield` program, as `install` writes it, because a harness started from the Dock or an IDE
may not have it on `PATH`. The guard may be given as one shell string or as separate arguments. Give `--hook-timeout` the same
number as the entry's own timeout setting. For Cursor, `install` relies on `"failClosed": true` in the hook entry and not on the
launcher below, so set that key on a Cursor entry as well (`--print-entry --harness cursor` says so).

A hook entry that ran `pnpm dlx block-no-verify` becomes

```text
intentshield wrap-hook --harness claude --hook-timeout 5 -- pnpm dlx block-no-verify || { rc=$?; [ "$rc" -eq 2 ] || echo "IntentShield hook did not run (exit code $rc); this call is refused. In a terminal, run intentshield doctor; if there is no such command, install it (pipx install intentshield-mcp)." >&2; exit 2; }
```

The trailing `|| { ... }` is the launcher, which refuses the call when the shim itself cannot start;
`intentshield.wrap_hook.wrapped_command()` builds the exact string. **There is no installer for third-party
entries**: you edit the entry by hand, and `--hook-timeout` has to repeat the timeout the entry gives the hook
(the shim keeps its deadline under it; without it a shorter shipped timeout fires first). What the shim does with
the guard's reply:

| the guard does | the shim sends |
|---|---|
| exit 2, with or without text on stderr | a deny with a reason (a bare exit 2 is not a refusal on every build: Codex 0.166.0 ran the call) |
| any other non-zero exit, cannot be started, still running at the deadline (30 s by default) | a deny that says so |
| exit 0 with a deny or block verdict | a deny in the harness's own shape |
| exit 0 with several verdicts (for example in `hookSpecificOutput` and at the top level, or `continue: false`) | the strictest: deny over ask over allow |
| exit 0 with `ask` | an ask only where this build, in this mode, is measured to enforce one; otherwise a deny that says what the guard wanted |
| exit 0 with JSON that names no verdict, or an explicit allow | the guard's bytes unchanged, so a rewrite or note still arrives |
| exit 0 with a verdict word it does not know, text that is not a JSON object, or more than 1 MB | a deny |
| exit 0 with nothing on stdout | `--on-empty deny` (the default): a deny; `--on-empty allow`: the call runs |

The last row is the cost. Most guards print nothing for an allow, so the default blocks every guard that signals
allow by silence, and `--on-empty allow` lets through the guard that failed before it decided, which also
prints nothing. Only events that check a call are translated; others pass to the guard unchanged. The version
comes from `--version` or the record `install` and `doctor` keep, and the mode from the process tree unless
`--mode` or `INTENTSHIELD_HARNESS_MODE` says.

What was measured: headless, macOS, a stub model, one or two runs per cell. On the 12 (build, cell) pairs where
the shipped verdict of one of six captured third-party guards did not survive, the same bytes behind the shim
were blocked in 12/12, and IntentShield's own installed hook in 11/11 pairs with a result. Nine of the 12 are the
`|| exit 2` launcher alone (launcher-only reproduced the 5 that were launched), and a hook that denies everything
scores the same on every survival cell. So this shows that verdict delivery can be repaired by a thin wrapper,
not that the wrapped guard is better, and nothing was measured about a guard's detection. See
`results/hook-fidelity/compare/README.md`.

## What `install` writes

`intentshield install` runs `<harness> --version` and records it in `~/.intentshield/harness-versions.json`. When the harness is
not on `PATH`, or its `--version` prints no number or does not answer within 20 s, it says that it could not read the version.
On Claude Code, and on Gemini CLI with `--builtin-tools --gemini-ask`, a call that would normally ask you is then blocked instead,
which is the safe side (put the harness on `PATH` and run `intentshield doctor` to record it). On Codex CLI, Copilot CLI, Cursor, OpenCode
and Gemini CLI without those two flags no verdict depends on the version.

When `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `COPILOT_HOME` or `XDG_CONFIG_HOME` names another directory, the harness reads its user settings there, so `install`,
`uninstall`, `doctor` and `scan` use that directory, and with `--builtin-tools` the guard asks before a command changes those
settings. A session started without the variable reads the usual one (`~/.claude`, `~/.codex`, `~/.copilot`): run `install` once for each one you use.

`install` then writes two things into the hooks that check a call (Claude Code, Codex and Gemini; Cursor keeps `failClosed`,
Copilot CLI refuses a call whose hook fails, and OpenCode's plugin does: all three get the deadline only): the
hook's own deadline and the launcher above. The deadline is `--deadline 30` on the hook command, so a slow judge or database answers
with a refusal before the harness's timeout, which every harness measured treats as permission to run the call. `install` has no
`--deadline` option of its own; to change the number, edit it in the hook command in the settings file (`intentshield-hook --help`
gives the range; `0` is no deadline). `INTENTSHIELD_HOOK_DEADLINE` applies only to a hook command with no `--deadline`. The launcher
makes a hook that cannot start, with exit 126 or 127, exit 2 with a reason. It is for POSIX shells and is left out on Windows.

`--no-translate`, or `INTENTSHIELD_HOOK_TRANSLATE=off` at run time, writes the hook as
it was before: verdicts are sent as the guard made them, with no deadline and no launcher. `intentshield doctor`
warns about a call hook installed without them.

## Scan the servers you use

```sh
intentshield scan                  # every MCP config found; or name files: intentshield scan .mcp.json
intentshield scan --no-connect     # read the configs only; start no server
intentshield scan --format sarif   # for GitHub code scanning; also --format json
```

For a repository, the same check runs before each commit and in CI, without starting a server. Both need a version after 0.4.7:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Suhas-123-cell/IntentShield
    rev: <version>
    hooks: [{id: intentshield-scan}]
```

```yaml
# a step of a GitHub workflow, after actions/checkout
- uses: Suhas-123-cell/IntentShield@<version>
  with:
    fail-on: warning   # the default; or error
    sarif: mcp.sarif   # optional, for github/codeql-action/upload-sarif
```

`scan` starts each stdio server as its client would and connects to each Streamable HTTP server (with only the environment its config names plus basics such as `PATH` and `HOME`),
lists its tools without calling any, and checks them offline: poisoned descriptions, split instructions, self-disclosure
parameters, shadowed names, credentials written into a config, and tools that changed since the last scan. It exits 0 when no
error-level finding remains (also when no MCP config is found), 1 when one does, and 2 when a named file is missing or unreadable
or no server could be started or read. An entry that is not an object, or has no `command` or `url`, is listed as
`not scanned: malformed entry` with the reason. What each finding means, what to do about it and the exit codes are in
[layers.md](layers.md#what-a-scan-finding-means).

## Upgrading and removing IntentShield

**Upgrade** the package the way you installed it, then install again, so that each hook entry gets what the new version writes:

```sh
uv tool upgrade intentshield-mcp      # or: pipx upgrade intentshield-mcp
intentshield install claude           # repeat for each harness, with the options you used before (--builtin-tools, --scope project, ...)
intentshield doctor                   # after you have started the harness and sent a prompt
```

A reinstall prints the options it dropped: without `--builtin-tools` the shell, file
and web rules are off again. Wrapped servers keep working and need no new `wrap`. What changes for you in a
release is in [CHANGELOG.md](../CHANGELOG.md), under "Upgrading from" the version you had.

The databases in `~/.intentshield` (`hooks.db`, `threats.db`, the gateway's and each proxy's) carry a schema version, which a new release
sets the first time it opens one. A file written by a newer release does not stop the hook; `intentshield doctor` warns about a `hooks.db` or `threats.db` written by a newer release, and does not look at
the gateway's or a proxy's database. A `wrap` of a server whose name is longer than 100 characters names its
files with the first 100 characters of the name and the hash.

**Remove everything.** Undo the changes to your files before you remove the package, because a hook entry that names a program that no longer
exists makes the launcher refuse each call the hook guards, and a wrapped server whose proxy is gone does not start. `intentshield doctor` shows
which harnesses have hooks and which files are wrapped.

```sh
intentshield uninstall claude         # repeat for codex, copilot, cursor, gemini and opencode; add --scope project for a project install
intentshield unwrap .mcp.json         # for each file you wrapped: ~/.claude.json, .cursor/mcp.json, ~/.codex/config.toml, ...
uv tool uninstall intentshield-mcp    # or: pipx uninstall intentshield-mcp, or pip uninstall intentshield-mcp
rm -r ~/.intentshield                 # last: the databases, a judge key, the proxy configs and the backups the first two commands read
```

`uninstall` and `unwrap` remove the entries that `install` and `wrap` added and keep every other change you made since. For a settings
file with comments, the saved original is put back byte for byte if you have not changed the file. `uninstall` also removes a
directory that `install` created for its file (a project's `.cursor`, for example) when nothing else is left in it. They leave
`~/.intentshield` in place.

## Troubleshooting

`intentshield doctor` names most problems and their fixes. The messages of `install`, `wrap`, `scan` and `doctor`,
and longer notes (Codex hooks not yet trusted, a tool that has gone from the client's list, a server that lacks a variable, the
judge offline), are in [troubleshooting.md](troubleshooting.md).

## Adaptive threat memory and threat packs

New attacks should not need a new release. Two mechanisms adapt a running install, both evidence
only: they can send a call to review or, when the operator says so, block it; they never allow
anything and never relax a built-in rule.

- **Threat memory** (`threat_memory.py`, on by default). When the deterministic rules confirm an injection, the memory keeps what
  the attack used: the addresses, URLs, accounts and paths it named, their domain once an attacker rotates local parts across runs,
  word fingerprints of the injected sentences (also with the trigger phrases blanked, so rewording exactly what the rules look for
  does not hide the payload), and how often each server produced attacks. One SQLite file is shared by every proxy and hook process,
  so what one session caught, the next session knows.

  Only rule-confirmed text teaches it, never its own matches; values the user typed are never learned or held against them;
  fingerprints that a benign gate corpus would contain are rejected; learned entries expire after 30 days. A server with attacks in
  5 distinct runs within 7 days is hostile: its outputs are read as possibly injected (weak evidence, never on a call's arguments)
  until the operator approves a call to it or allowlists it.

  What it learned on its own only asks (`REVIEW_KNOWN_THREAT`, a hook "ask"); an entry the operator confirms, or one from an
  imported feed or a trusted pack, blocks (`BLOCK_KNOWN_THREAT`). The file defaults to `threats.db` next to the proxy or hook
  database (`threat_memory_path` in the proxy config, `--threats` or `INTENTSHIELD_THREAT_DB` for hooks); turn it off with
  `threat_memory: false` or `--no-threat-memory` / `INTENTSHIELD_THREAT_MEMORY=0`.
- **Threat packs** (`rule_packs.py`). New detection rules, indicators and fingerprints shipped as a
  JSON file. A running proxy or hook picks up a new or changed pack within seconds, without a restart.
  A pack loads only if it verifies against a digest you pinned (`INTENTSHIELD_PACK_PINS`), your HMAC key
  (`INTENTSHIELD_PACK_HMAC_KEY` or `INTENTSHIELD_PACK_HMAC_KEY_FILE`) or a pinned Ed25519 key (`INTENTSHIELD_PACK_ED25519_KEYS`, needs
  `cryptography`, which `pip install "intentshield-mcp[signing]"` adds). Every rule must pass the same backtracking and breadth checks as learned rules and
  must not match the benign gate corpus. A tampered or older pack is refused and the last good one stays
  loaded. Point the proxy's `threat_packs_dir` or the hook's `--packs` / `INTENTSHIELD_THREAT_PACKS` at
  a directory; `configs/threat-packs/baseline.json` is an example built from the replayed incidents.

From a clone: the two `configs/` files below are not in the PyPI package. Copy them from the repository, or write your
own feed and pack in the same format.

```bash
intentshield-threats stats                                  # what the memory holds
intentshield-threats confirm <id>                           # make a learned indicator block
intentshield-threats allow partner.example                  # never flag this value or domain
intentshield-threats import configs/threat-feed.example.json
intentshield-threats pack --allow-unverified verify configs/threat-packs/baseline.json  # shows its digest
intentshield-threats pack --dir ~/.intentshield/packs --pin sha256:<digest> install configs/threat-packs/baseline.json
intentshield-threats pack export > learned.json             # share what one install learned
```

`benchmarks/adaptive_learning.py` (offline, deterministic) replays attack campaigns with mechanical rewordings: with the
attacker's infrastructure reused, the memory raised the catch rate from 0.67 to 1.00; with fresh addresses per attempt, from 0.67
to 0.93 (fingerprints alone); a family the rules miss went from 0.00 to 0.67 after hot-installing the baseline pack. It flagged
none of 1,756 benign paragraphs.

Read these as an upper bound: the attacks and the pack are self-authored, the rewordings are mechanical rather than an LLM's, and
a full rewrite leaves too little wording to recognize (`tests/test_adaptive_integration.py` shows both cases). The memory adds
about 5-25 ms to each hook process when small, and about 20 ms before a call and 40 ms after a result at its caps (5,000
indicators, 500 fingerprints).

Poisoning is bounded rather than prevented: an attacker can get a colleague's address learned, at review level; boilerplate after
an injection is not learned (fingerprints are anchored on the injected sentence, and a bare trigger's payload is learned only when
it names a destination).
