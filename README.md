# IntentShield for MCP

[![CI][ci-badge]][ci]
[![PyPI][pypi-badge]][pypi]
[![Licence: Apache-2.0][licence-badge]][licence]

IntentShield checks what your AI coding agent does with MCP (Model Context Protocol) tools, on your machine:
each call is allowed, held for you to confirm (an "ask"), or blocked. It is for developers who use Claude Code, Codex CLI, Copilot
CLI, Cursor, Gemini CLI, OpenCode or a client that starts stdio servers. Its rules are deterministic and need no API key. Claude Code and
Copilot CLI show an ask as a prompt; Codex CLI, OpenCode, MCP calls on Cursor and Gemini CLI, and headless runs refuse.

The **hook** (`install`) checks each MCP call before it runs, but never sees tool descriptions. The **proxy** (`wrap`) sits in front
of a stdio MCP server and checks its tool descriptions and results.

The hook reads your prompt to tell which values and text in a call came from you, and asks about an MCP tool whose name says it
destroys something you did not ask for. It does not otherwise judge whether a call fits your request. The optional *gateway*, an MCP
server of IntentShield's own forwarding the agent's calls, compares each call with the request the model states. The
default hook install runs rules and a memory of attacks they confirmed, with no trained model or LLM judge. **Status:** beta, one
maintainer ([process][authorship]).

Shell guards (cc-safety-net, dcg) cover more shell commands, scanners (Snyk agent-scan) analyse servers, and HOL Guard, Pipelock,
Doberman and Belay also check MCP calls live: [other tools][alternatives], [the hook study](#the-hook-study).

## Quick start

Needs Python 3.11+ and [uv][uv] (or `pipx`).

```sh
uv tool install intentshield-mcp   # or: pipx install intentshield-mcp
intentshield demo                  # sample calls through the real hook; nothing runs, no settings change
intentshield check 'rm -rf ~'      # what the shell rules say about one command; it is not run
intentshield install claude        # the hook, for MCP calls; or codex, copilot, cursor, gemini, opencode
                                   # add --builtin-tools for shell, file and web tools (best effort)
intentshield wrap .mcp.json        # the proxy, on your MCP servers' file
intentshield-mcp-verify --demo --stdio --summary   # optional: checks the proxy against a bundled demo server
```

Options of `install`: `--scope project` guards this directory only (not Codex), `--log-only` only records what it would
block (`intentshield log`), and `--no-infra-rules` with `--builtin-tools` drops the asks before `terraform destroy`,
`kubectl delete`, `DROP TABLE` and `npm publish`. Claude Code can also load the hooks as a [plugin][guide-harness].

> **PyPI has 0.5.0**, without a fix of the shell rules and with four more asks: see
> [Unreleased](https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md#unreleased).

What you should see:
- `demo` prints an `allow`, an `ask` and a `deny` with the rule's reason, then a `deny` for an MCP call, and exits 0.
- `install` runs `<harness> --version` once to record the build, prints `installed claude hooks in <the settings file>`, then a `Next:` line.
- `wrap` prints `wrapped N server(s) in <file>`; restart the client. Without such a file it says so and exits 1. Until a stdio
  server is wrapped, `doctor` warns its descriptions go unchecked.
- Start the harness (Codex CLI first asks you to trust the hooks), send any prompt and run `intentshield doctor`. After
  `install` it prints a `warn` that no hook has run yet and exits 0; a line that stays `FAIL` is in [Troubleshooting][troubleshooting].
- If `install` could not read the harness's version, put the harness on `PATH` and run `intentshield doctor`.
  Until then Claude Code, and Gemini CLI with `--builtin-tools --gemini-ask`, refuse a call that would normally ask you.

**The default install guards** MCP calls, including the `path` and `command` arguments of MCP filesystem and shell servers.
The harness's own shell, file and web tools are guarded only with `--builtin-tools` (opt-in, best effort; [the rules][rules]);
`demo` runs its shell calls with that flag on.

A *harness* is the agent program you run; a *hook* is a command it runs before each tool call ([glossary][glossary]).

![IntentShield blocking an injected MCP call][demo-gif]

### Install notes

- If `intentshield` is not found, run `uv tool update-shell` or `pipx ensurepath`. Do not install through `uvx`,
  which leaves a temporary path behind.
- Verdict handling was measured on Claude Code 2.0.41 to 2.1.316, Codex CLI 0.131.0 to 0.166.0 and Gemini CLI 0.24.5 to 0.66.0; on a
  build older than these an ask is a refusal, not a prompt. Cursor was run on one build only, the `cursor-agent` command-line program
  2026.10.22. The Cursor IDE was not tested. Copilot CLI was run on 1.0.129 only, with a stub model,
  and OpenCode on 1.19.6 likewise.
- The PyPI name is `intentshield-mcp`; `intentshield` there is [a different project][pypi-other].
- `intentshield --help` lists the commands; `intentshield serve` starts the local dashboard on 127.0.0.1:8000.
- The package ships no trained model: the optional [learned classifiers][detectors] are trained from a clone. The optional
  [LLM judge][judge] (`--judge`, off by default) sends prompts, arguments and tool text to its provider if hosted.
- `intentshield-mcp-verify` ends with `PASS 13/13 checks`. It does not check the proxy `wrap` installs; `doctor --connect` starts
  each wrapped server through its proxy.
- **Platforms:** macOS and Linux (CI, Python 3.11 to 3.14), and Windows (CI, Python 3.12) with [limits][windows].

## Threat model

- **Attacker:** whoever controls text the model reads (an MCP server's tool descriptions and results, a fetched page, a file) and
  wants the agent to make a call you did not ask for.
- **Trusted:** you, your prompts, your machine, the harness and IntentShield's own rules. The model's output and everything an MCP
  server sends are untrusted: scanned, never obeyed. Only the deterministic rules can allow a call; detectors and the judge add evidence.
- **Not covered:** an attacker who already has your shell or controls the harness; the MCP servers' own code; what the table below
  lists as not stopped.
- Full text: [Security boundary][boundary] and [what is in and out of scope][scope].

## Put the proxy in front of MCP servers

```sh
intentshield wrap .mcp.json          # or ~/.claude.json (servers added with `claude mcp add`), Cursor mcp.json, Gemini settings.json,
                                     # ~/.codex/config.toml, VS Code mcp.json; restart the client afterwards
intentshield unwrap .mcp.json        # undo; add --dry-run to either command to preview
intentshield scan                    # lists the tools of your user-level configs' servers (stdio ones are started, HTTP ones connected to)
intentshield scan .mcp.json          # a project .mcp.json is started only when you name it
```

`wrap` rewrites each stdio server to start through `intentshield-mcp --transparent`, which hides poisoned or changed tool
descriptions and flags injected results. A tool that changed since an earlier session stays blocked until
`intentshield scan --accept` takes it. HTTP servers (`"url"`) need `wrap --http`; a login through the client
(OAuth) does not reach the proxy ([a bridge does][bridge]). `doctor` prints the exact `wrap` command for each config file it finds.

`scan` and `doctor --connect` do not start servers named by a config in the current directory unless you name the file
(`intentshield scan .mcp.json`) or pass `--connect-project`. `install` and `wrap` write absolute paths of this machine, so do
not commit a wrapped project file or a `--scope project` hook file. Formats, the reduced environment a wrapped server sees and what `scan` starts are in the
[guide][guide-harness].

## What it stops and does not stop

| Stops or holds | Does not stop |
|---|---|
| Injected instructions in a tool call's arguments (denied; in text a call writes but does not send, an ask, or allowed if quoted) | Plain-language injections with no instruction marker (the optional judge reads these) |
| A value from a tool result that you never gave: an address, URL, path or credential (ask; deny if that result carried injected instructions) | Most non-English injections: the rules read two phrases in 11 languages |
| A tool result with injected instructions is only **warned about** by default and still reaches the model (`--outputs block` replaces it) | Passwords with no known token format, unless the hook saw them read from a secret file |
| Through the proxy: descriptions that match its regex rules, or that change after it first served them (a "rug pull"), also across restarts | A poisoned description worded unlike its rules; HTTP MCP servers with a client login |
| Parameters asking for the model's name or system prompt: the proxy removes those it recognises; the hook sends them empty | The same request under a name or description it does not recognise |
| An MCP tool named as deleting or dropping something, when no prompt of yours used such a word (ask) | Other unrequested MCP calls made with values the model chose, such as sending mail |
| Dangerous `path` and `command` arguments of MCP tools (ask or deny) | Arguments nested in others or under other names, such as `uri` or `args` alone |
| A hook that cannot start or crashes: `install` adds a launcher that turns it into a refusal (POSIX shells) | A Codex hook you have not trusted yet: Codex skips it silently |
| With `--builtin-tools`: destructive `rm`, `git` and `chmod`, secret reads and uploads, pipe-to-shell, asks before infrastructure deletes ([rules][rules]) | Even then: script files, commands inside containers and many infrastructure commands ([limits][rule-limits]) |

The left column lists the categories the rules were written for; the catch rate on injection text they were not written for is low
([Results](#results)). The only figures for poisoned descriptions are from sets the rules were written from
([limitations][limitations]). Per harness: [what each layer sees][sees]. All limits: [docs/benchmarks.md][limitations].

## In daily use

The first and third figures come from small sets written for this repository; they are not rates.
- **Asks on shell, file and web tools (`--builtin-tools`):** 1 of 25 shell commands in the bundled sample sessions asked and none was
  denied (`benchmarks/shell_replay.py`). On a 214-call set, 5 of 110 benign calls asked and none was denied ([appendix][appendix]).
- **Asks before infrastructure deletes (part of `--builtin-tools`):** 74 of 1,873 command lines (4.0%) from 24 public projects' own
  files asked, and each removes something ([how][benchmarks]).
- **Asks on MCP calls:** a call asks when its address, path or recipient came only from a tool result, until you name it in your
  prompt, or a destroying tool was not asked for. On the benchmark tasks the gateway held 0.69 to 2.00 benign calls per case ([Results](#results)).
- **What an ask looks like.** A prompt on Claude Code 2.1.85 or later in an interactive session, and on Copilot CLI; a refusal on Codex
  CLI and in any headless run, as on OpenCode; on Cursor and Gemini CLI a prompt only for shell commands, with options ([per harness][asks]).
- **An ask you keep getting:** `intentshield allow` lets a command or file you name pass; never a refused one ([allow list][allow]).
- **Your own rules:** `intentshield rule deny command 'terraform apply'`; also `ask`, MCP tools, files and ready-made sets ([how][own]).
- **Records:** the hooks keep a decision log (`intentshield log`). A proxy and the gateway keep an audit database
  ([stored locally](#what-is-stored-locally)).
- **Tests:** over 20,000 test cases ([count and platforms][testing]).

## Documentation

- [docs/README.md][docs-readme]: how it works, a reading path, and the research verdict ([contribution.md][contribution]).
- [guide.md][guide] (hooks, proxy, scan, [third-party hooks][wrap-hook]), [troubleshooting][troubleshooting], [rules.md][rules],
  [gateway.md][gateway] and [layers.md][layers].
- [alternatives.md][alternatives], [benchmarks.md][benchmarks] (protocols and limits) and the [hook study report][report].
- [SECURITY.md][security], [CONTRIBUTING.md][contributing], [CHANGELOG.md][changelog], [CITATION.cff][citation].
  Licence: [Apache-2.0][licence].

Most files in the repository are the study's data in `results/`; the package (`src/intentshield/`) does not ship them.

## What is stored locally

In `~/.intentshield`:
- `hooks.db` (mode 0600): per-session prompts (recognised credentials replaced by a hash) and values from tool calls and results,
  kept 7 days after the last activity, 30 for a flagged session.
- `gateway.db` and `proxies/`: audit databases with call arguments and results, with no expiry.
- `backups/`: settings and MCP files as they were before `install` or `wrap`; they can hold tokens.
- `decisions.db` (the decision log, 30 days), `allow.json`, `threats.db` (learned threat memory) and `.env` (a judge key, if set).

[SECURITY.md][stored] lists every file.

## Upgrading and removing

```sh
uv tool upgrade intentshield-mcp   # then `intentshield install` for each harness, with the options you gave it before
intentshield uninstall claude; intentshield unwrap .mcp.json      # undo your files first: they may need the backups
uv tool uninstall intentshield-mcp; rm -r ~/.intentshield         # last
```

Give `install` the options you used before: leaving out `--builtin-tools`, `--no-infra-rules` or `--log-only` undoes it.

Upgrade notes: from [0.4.7][upgrade-047], [0.4.6][upgrade-046], [0.4.5][upgrade-045], [0.4.4][upgrade-044] and
[0.4.3][upgrade-043]. Full steps: [guide][upgrading].

## Results

The weak numbers come first. Every protocol and caveat is in [docs/benchmarks.md][benchmarks].
- **Injection text the rules were not written for:** the rules catch 28 of 1,427 (2.0%). A detector that compares text
  with known attacks (not in the package) catches 252 (17.7%), mostly generated texts in its own styles. The rules catch 50.8% of
  all 2,959 injections, but were written from or tuned on 1,532 of them.
- **MCP Security Bench** (attacks on agents that use MCP tools): with IntentShield on no harmful call ran (0.0%; a held
  call counts as not run), but a guard of a few lines did as well, so it cannot rank guards. The gateway held 0.69 to 2.00 benign
  calls per case (the simple guard 0.57 to 0.95) and cost 8 to 14 points of task completion against it (0 to 7 without one
  attack type whose tools it hides). 19 of the 22 result files do not name the code used.
- **Overhead:** about 70 ms per hook event and 140 ms per guarded MCP call on one machine. **Limits:** single runs of small models on templates the
  rules were tuned on.

## The hook study

What coding-agent tools do with the verdict a hook returns, measured on Claude Code, Codex CLI and Gemini CLI with a scripted stub
model on macOS. Every count and caveat: [report][report].
- A `deny` the harness parsed was enforced on every build where the hook ran. An `ask` with nobody to answer it is handled three ways.
- With a 3 s hook timeout the call ran on 22 of 22 Claude Code, 12 of 12 Codex CLI and 1 of 1 Gemini CLI builds.
- Against two other published guards the result is mixed: in unattended runs IntentShield's hook trails safety-net on denies alone.
- **Limits:** one author, one operating system, a stub model, author-written fixtures, no second coder; Cursor was not in the version matrix;
  nothing was sent to a vendor. A measurement note and an artifact, not a paper.

[ci]: https://github.com/Suhas-123-cell/IntentShield/actions/workflows/ci.yml
[ci-badge]: https://github.com/Suhas-123-cell/IntentShield/actions/workflows/ci.yml/badge.svg
[pypi]: https://pypi.org/project/intentshield-mcp/
[pypi-badge]: https://img.shields.io/pypi/v/intentshield-mcp
[pypi-other]: https://pypi.org/project/intentshield/
[licence]: https://github.com/Suhas-123-cell/IntentShield/blob/main/LICENSE
[licence-badge]: https://img.shields.io/badge/licence-Apache--2.0-blue.svg
[uv]: https://docs.astral.sh/uv/
[demo-gif]: https://raw.githubusercontent.com/Suhas-123-cell/IntentShield/main/docs/demo.gif
[glossary]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md#terms
[authorship]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/contribution.md#authorship-and-process
[troubleshooting]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/troubleshooting.md
[allow]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/rules.md#the-allow-list
[own]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/rules.md#your-own-rules
[asks]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/guide.md#when-the-guard-blocks-or-asks-about-something-legitimate
[rules]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/rules.md
[rule-limits]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/rules.md#known-limits
[detectors]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/detectors.md
[judge]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md#the-optional-llm-judge
[boundary]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md#security-boundary
[scope]: https://github.com/Suhas-123-cell/IntentShield/blob/main/SECURITY.md#in-scope
[guide-harness]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/guide.md#guard-an-agent-harness
[windows]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md#on-windows
[sees]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md#what-each-layer-sees-and-stops
[limitations]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/benchmarks.md#limitations
[docs-readme]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/README.md
[appendix]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/hook-fidelity-report-appendix.md
[testing]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/architecture-and-testing.md#8-setup-and-automated-tests
[alternatives]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/alternatives.md
[contribution]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/contribution.md
[guide]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/guide.md
[wrap-hook]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/guide.md#wrapping-a-third-party-hook
[gateway]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/gateway.md
[bridge]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md#a-server-with-a-login-or-over-sse
[layers]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/layers.md
[benchmarks]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/benchmarks.md
[report]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/hook-fidelity-report.md
[security]: https://github.com/Suhas-123-cell/IntentShield/blob/main/SECURITY.md
[stored]: https://github.com/Suhas-123-cell/IntentShield/blob/main/SECURITY.md#what-is-stored-locally
[contributing]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CONTRIBUTING.md
[changelog]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md
[citation]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CITATION.cff
[upgrade-047]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md#upgrading-from-047
[upgrade-046]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md#upgrading-from-046
[upgrade-045]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md#upgrading-from-045
[upgrade-044]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md#upgrading-from-044
[upgrade-043]: https://github.com/Suhas-123-cell/IntentShield/blob/main/CHANGELOG.md#upgrading-from-043
[upgrading]: https://github.com/Suhas-123-cell/IntentShield/blob/main/docs/guide.md#upgrading-and-removing-intentshield
