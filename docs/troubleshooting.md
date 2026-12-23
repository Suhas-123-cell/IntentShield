# Troubleshooting: messages, `doctor` and what to run

> Describes main; the PyPI release 0.4.7 differs: see [CHANGELOG.md#unreleased](../CHANGELOG.md#unreleased).

Find the message you see in one of the two tables: why it is printed, and what to run. The [notes](#notes) explain the longer
cases, one heading each. For a call that was blocked or asked about, see
[the guide](guide.md#when-the-guard-blocks-or-asks-about-something-legitimate).

| Where the message comes from | Read |
|---|---|
| `install`, `wrap`, `scan`, `serve`, or a hook's stderr | [Install, wrap and scan](#install-wrap-and-scan) |
| `intentshield doctor` | [doctor](#doctor) |
| no message: a tool is missing, a server lacks a variable, a session hangs, every ask is refused | [Notes](#notes) |

## Install, wrap and scan

Any other option that a reinstall drops prints `replaced the previous install; no longer set: <option>`.

| you see | why | what to run |
|---|---|---|
| `command not found: intentshield` | the directory that `uv tool` or `pipx` installs into is not on `PATH` | `uv tool update-shell` (or `pipx ensurepath`), then open a new terminal |
| `externally-managed-environment` (from `pip`) | the system Python does not let pip change it | `uv tool install intentshield-mcp`, or `pipx install intentshield-mcp` |
| `pip` says it ignored versions that "require a different python version", or `uv` says "depends on Python>=3.11" | IntentShield needs Python 3.11 or newer | `uv tool install --python 3.12 intentshield-mcp` (uv fetches the interpreter) or `pipx install --python python3.12 intentshield-mcp` |
| `could not read the version of <harness>` | `install` runs `<harness> --version`; the harness is not on `PATH`, printed no number or did not answer. On Claude Code, and Gemini CLI with `--builtin-tools --gemini-ask`, an ask is refused until the version is recorded | put the harness on `PATH` (Cursor's program is `cursor-agent`), then `intentshield doctor`, which records the version |
| `CLAUDE_CONFIG_DIR is set to <dir>`, `CODEX_HOME ...`, `COPILOT_HOME ...` or `XDG_CONFIG_HOME ...`, `... reads its user settings from there` | the harness reads its user settings from that directory, so `install` wrote the hooks there; nothing is wrong | to guard a session started without the variable as well, run `intentshield install <harness>` once without it |
| `<file>, line <n>: the file already defines hooks... as an inline value or a single table` (from `install codex`) | Codex's `config.toml` writes its `hooks` in a form that the `[[hooks.EVENT]]` tables IntentShield adds cannot sit beside; nothing was written | convert those hooks to `[[hooks.EVENT]]` tables, then `intentshield install codex` again (`--dry-run` prints the block it adds) |
| `intentshield serve: port <n> is in use` | another program (often a dashboard started earlier) listens on that port | `intentshield serve --port <the port it suggests>` |
| `intentshield serve: INTENTSHIELD_CONTROL_TOKEN is required when INTENTSHIELD_AGENT_TOKEN is set` | the agent token is set and the operator's is not; the server did not start | set `INTENTSHIELD_CONTROL_TOKEN` as well ([gateway](gateway.md#production-settings)), or unset the agent token |
| `intentshield serve: port <n> is not a port number (use 1 to 65535)` | `--port` was 0, negative or above 65535; the server did not start | `intentshield serve --port 8000`, or another number in that range |
| `holds a number that JSON cannot write back` | the file holds `NaN`, `Infinity` or a number such as `1e400`; it was left unchanged | change that number, then run the command again |
| `not started (config in the current directory)`, and `scan` exits 2 | the servers of a project's `.mcp.json` are code the repository chose, so a bare `scan` does not start them | `intentshield scan .mcp.json`, or `intentshield scan --connect-project` |
| `intentshield wrap: at least one server was skipped (see above)`, and `wrap` exits 1 | `wrap` could not rewrite a stdio server for a reason you can fix, such as `${VAR}` in its command line, wrapped the rest and said why in a `skipped <name>:` line; that server is not behind the proxy. An HTTP server is skipped with exit 0 | fix what the `skipped` line names, then run `wrap` again |
| `intentshield wrap: <file> was not found`, and `wrap` exits 1 | the file does not exist | name the file your client reads: `~/.claude.json` for servers added with `claude mcp add`, or a project's `.mcp.json` |
| `IntentShield: the allow list next to <db> is not read, because <why>` (on the hook's stderr) | `<why>` is that `INTENTSHIELD_HOOK_DB` in the environment names the database, that `HOME` is not the account's own, or that the list's directory is not named `.intentshield`; nothing is relaxed | unset the variable, or keep the list at `~/.intentshield/allow.json` and run the harness with your own `HOME` |
| `IntentShield: the allow list <path> is not used, because <problem>. Nothing is relaxed until it is fixed` (and `intentshield allow: <path> is not used, ...`) | the file is not yours alone (`it is not yours alone ...: chmod 600 <path>`), is not a plain file, is too large or is not an allow list | `chmod 600 <path>` as yourself, or fix or replace the file; `intentshield allow list` says more |
| `IntentShield: your own rules could not all be read (<why>), so one of them may be about this call. The user can fix that file or move it aside.` (an ask on every call) | a `rules.json` is damaged, is a link that leads nowhere, or can be changed by another account | fix what `<why>` says (`intentshield rule list`), or move the file aside |
| `intentshield: ignored <NAME> from <file>: a .env found by searching cannot set these` | a `.env` found by searching from the working directory (often a checkout's own) held a token, a path or another setting that only the environment or `~/.intentshield/.env` may set; it was left out | export `<NAME>`, or put it in `~/.intentshield/.env` |
| the built-in rules for the shell, file and web tools were on and are now off | you ran `install` again without `--builtin-tools`; the files are written as before and the message prints the command that keeps them | `intentshield install <harness> --builtin-tools` (add `--scope project` if you used it) |
| `could not save the tool hashes to <file>` | `scan --pins` names a file or place you cannot write | give `--pins` a file in a directory you can write, or `--no-pins` |
| `TimeoutError: it did not list its tools within <n> s` | a server that downloads its package on its first start is slow | start it once by hand, or `intentshield scan --timeout 120` |
| `this command needs the package '<name>', which is not installed` | a `--no-deps` install runs only the hooks, `wrap-hook`, `install`, `uninstall`, `doctor` (`--connect` needs the full install), `demo` and `scan --no-connect`; the proxy, `wrap`, the dashboard, `scan` with a connection and the verifier print this and exit 2 | `pip install intentshield-mcp` |
| `is in the cache of a run-once launcher (uvx, pipx run, npx)` | `install` was run through `uvx`; a cache clean would delete the path it records | `uv tool install intentshield-mcp`, then `intentshield install <harness>` |
| `cannot use <directory> (Permission denied)` | `install` or `wrap` edits the harness's settings file (or the MCP file you name) and keeps its records in `~/.intentshield`; one of them is not writable by you; nothing was changed | fix the permissions or the read-only mount, then run the command again |
| `is not valid JSON` | Claude Code's and Cursor's settings files are strict JSON (Gemini's `settings.json` and files in a `.vscode` folder may have comments: [the note below](#geminis-settingsjson-has-comments-or-trailing-commas)); the file was not touched | remove the comments and trailing commas, or fix the syntax error the message points at, then run the command again |

## doctor

`intentshield doctor` checks every harness's user and project settings file, then the MCP configs it finds (Claude Code, Cursor,
Gemini CLI, Codex CLI, Copilot CLI, VS Code and OpenCode).
- A line is `ok`, `note`, `warn`, `FAIL` or `--` (no IntentShield hooks for that harness). It exits 1 when any line is `FAIL`; `note`
  and `warn` lines do not change the exit code.
- A `note` line is a measured fact about your harness version (for example that a hook which prints nothing lets the call run). It
  needs no action unless it names one. Only `FAIL` is a fault. A repeated line is printed and counted once. `doctor` prints
  the notes only with `--verbose` and counts them in its summary either way. The `ok` line of a hook names the options that are
  on (`--builtin-tools`), and whether the infrastructure rules are off (`--no-infra-rules`).
- For each file whose wrapped servers passed it prints an `ok` line that names them: the proxy config exists and the server's command
  is found. The summary counts the problems, the warnings and the notes.
- `--connect` also starts each wrapped server once through its proxy and lists its tools, which runs the server's code;
  `--connect-project` adds the servers named by files in the working directory. With nothing wrapped it says so. Without them `doctor`
  starts nothing, and apart from recording each harness's version it only reads.

| you see | why | what to run |
|---|---|---|
| `warn ... installed just now; no hook has run yet` (or `installed <n> minute(s) ago`) | expected for the first hour after `install`: the harness has not run a hook | start the harness, send any prompt (every hook event counts, not only a tool call), then `intentshield doctor` again |
| `FAIL <harness> (<file>): installed, but no hook has run since <time>` | an hour has passed and the harness has run no hook. For Codex the line adds that it skips hooks nobody has trusted ([Codex hooks not yet trusted](#codex-hooks-not-yet-trusted)) | start `codex` and approve the IntentShield hooks; for another harness, `intentshield install <harness>` again |
| `warn <harness> (<file>): installed; the only events ... reached the hook from a process that is not <harness>` | the hook records whether the harness is among its ancestors; an event piped in by hand (`echo '{...}' \| intentshield-hook claude`) comes from your terminal and is not counted as a run. An IDE that starts the harness under another name looks the same; Cursor cannot be told apart | start the harness and send any prompt |
| `warn <harness>: the version of <program> could not be read` | Claude Code, or Gemini CLI with `--builtin-tools --gemini-ask`: the harness is not on `PATH` or its `--version` gave no number, so a call that would ask you is blocked instead. For the other harnesses it is a note under `--verbose` | put it on `PATH`, then run `intentshield doctor` once |
| `FAIL ... no IntentShield hook for <events>; run intentshield install <harness>` | the settings file lacks one of the hook events | `intentshield install <harness>` |
| `FAIL ... the hook executable <path> does not exist` | the environment that held `intentshield-hook` was deleted | `intentshield install <harness>` from the environment you use |
| `FAIL ... starts with #!<interpreter>, which does not exist` | a virtual environment whose Python was removed or upgraded; with the launcher the line is a `warn`, because the launcher refuses the call, but results and prompts go unchecked | `intentshield install <harness>` from the environment you use |
| `FAIL ... the hooks are installed but switched off: disableAllHooks is true in <file>` | a Claude Code setting runs no hooks (the message can also name `allowManagedHooksOnly`) | remove the key the message names, or set it to `false`, in the file it names |
| `warn codex (<file>): [features] codex_hooks is false, which can switch Codex's hooks off` | only an explicit `false` of `codex_hooks` or `hooks` under `[features]` warns (`install codex` prints the same warning); whether a given Codex build honours the flag was not tested | remove the line or set it to `true` |
| `FAIL ... the <event> matcher ... does not match MCP tools` (and the same for `Bash` with `--builtin-tools`) | the matcher in the settings file no longer selects those tools | `intentshield install <harness>` again |
| `FAIL ... the groq judge has no GROQ_API_KEY in ~/.intentshield/.env` (and the same for the other judges) | the hook runs on the rules alone; a key exported only in your shell is a `warn`, because a harness started from the Dock or an IDE does not inherit it | `intentshield install <harness> --judge groq` stores the key. The `custom` judge also needs `INTENTSHIELD_JUDGE_URL` in that file: `install <harness> --judge custom:<model> --judge-url <URL>` stores both |
| `nothing is installed: no IntentShield hooks and no wrapped MCP server were found` | `doctor` found neither a hook nor a wrapped server in the usual config files of each client or of this directory; that is a statement, not a failure, and the exit status is 0 | `intentshield install <harness>`, or `intentshield scan <file>` for a server wrapped in some other file |
| `--connect: no wrapped MCP server was found to start` | `doctor --connect` found no wrapped server in the usual files | `intentshield wrap <file>` |
| `FAIL <file>: <server>: the server's command '<cmd>' is not on PATH` (or `does not exist`) | the proxy cannot start the server it wraps and the harness shows it as failed | install the command, or put its absolute path in the entry and wrap again |
| `warn <file>: <n> stdio server(s) not behind the transparent proxy, so their tool descriptions go unchecked: <names>` | those servers are not wrapped | `intentshield wrap <file>` |
| `warn <file>: <n> stdio server(s) not behind the transparent proxy, so their tool descriptions go unchecked, and intentshield wrap skips them as written: <name> (<reason>)` | `wrap` would skip these entries: the command line uses `${...}`, `$VAR` or `%VAR%`, or the entry is malformed | write the entry without the interpolation, or move the value to `env`; `intentshield wrap --dry-run <file>` says what to change |
| `warn <file>: <n> entry(ies) are not servers a client can start, and intentshield wrap skips them: <name> (<reason>)` | the entry is not an object, or has no `command` or `url`; `wrap` skips it and exits 1, and `scan` lists it as `not scanned: malformed entry` | fix or delete each entry |
| `-- <file>: <n> HTTP or SSE server(s) (<names>) are not behind the proxy` | nothing checks their tool descriptions; the last line of `doctor` says so too | `intentshield wrap --http <file>`, or [a bridge](layers.md#a-server-with-a-login-or-over-sse) for a server you log in to through the client or that speaks SSE |
| `warn <pins file>: the proxy blocks <n> tool(s) of <server> that changed since you accepted them` | the server's tool reads differently from what an earlier session served ([the note below](#a-tool-changed-and-is-blocked)) | read the new text in the line; if you trust it, `intentshield scan --accept <server>`, then restart the client |
| `-- <harness>: its hooks are in <file>, which only a session started with <variable>=<dir> reads`, and a last line `nothing is guarded in this environment` | `install` ran with `CLAUDE_CONFIG_DIR` or `CODEX_HOME` set, and this shell does not have it | set the variable for the harness too, or run `intentshield install <harness>` once without it |
| `warn <file>: <server>: the proxy hides <n> of its <m> tool(s) (<names>)`, and a last line `the proxy hid <n> tool(s) of your servers, <w> warning(s) above; no check failed` | `doctor --connect` started the server through its proxy, which hid tools whose descriptions matched a rule (see [the note below](#a-tool-has-gone-from-the-clients-list)) | `intentshield scan <file>` names the rules that matched |
| `FAIL ... runs the proxy with a missing config` | the proxy config the entry names is gone | `intentshield unwrap <file>` restores the entry from the copy `wrap` kept, or edit it by hand |
| `Claude Code 2.1.322: a hook that prints nothing or malformed JSON allows the call, with or without onFailure: block` (a `note` line; for Codex, "a hook's ask, an empty reply, malformed JSON, exit 1, 126, 127 and a timeout all let the call run") | what was measured for the detected version: a fact about the harness, not a fault in your install | nothing; `doctor --verbose` lists the notes |
| `version unknown` | the harness was not on `PATH` when `install` or `doctor` ran; until the version is recorded, every ask is sent as a refusal | put the harness on `PATH`, then `intentshield doctor` |
| `FAIL ... the hook command names '<program>' without a path` | the hook entry runs `intentshield-hook` by name, so it depends on the harness's `PATH`, which can differ from your shell's; the message says whether your shell finds it | `intentshield install <harness>` again |
| `FAIL ... the hook reads built-in tools but its PreToolUse matcher does not send Bash` | the hook has `--builtin-tools`, but the Claude Code matcher in the settings file no longer selects `Bash` | `intentshield install claude --builtin-tools` again |
| `warn ... the hook database predates run records; cannot tell whether the hooks run` | `doctor` could not read when each hook last ran from `hooks.db`, a database from before the hooks recorded runs | start the harness, send any prompt, then `intentshield doctor` again |
| `FAIL ... cannot read the settings file: <why>` and `warn <file>: cannot read MCP servers: <why>` | the file does not parse or you cannot read it; `<why>` says which | fix the file or make it readable by you, then `intentshield doctor` again |
| `note ... the recorded harness version was stale (<why>); refreshed now. Until then the hook sent every ask as a refusal` | the harness was upgraded, replaced or moved after `install` recorded its version, and `doctor` has recorded the new one. Shown with `--verbose` | nothing |
| `FAIL ... --gemini-ask is on, but Gemini CLI <version> ran a call its hook asked about in yolo mode`; `warn ... --gemini-ask is on: interactive sessions get a prompt, but a headless run waits ...`; `warn ... --gemini-ask is on, but the Gemini CLI version could not be read` | the flag is for interactive Gemini CLI 0.66 or later only; see [the note below](#gemini-cli-waits-for-ever-on-an-ask) | update Gemini CLI, or `intentshield install gemini` again without `--gemini-ask` |
| `warn gemini ...: --gemini-ask is on without --builtin-tools, so it changes nothing` | no shell command is checked without `--builtin-tools`, and Gemini CLI refuses every ask about an MCP call | `intentshield install gemini --builtin-tools --gemini-ask`, or install without `--gemini-ask` |
| `warn <path>: the allow list is not used, because <problem>` / `warn <path>: this allow list is not read ...`; and `-- <path>: allow list: <n> entry(ies) that let a call ... pass` | the hooks relax nothing, for the reason the line gives (the same as the two stderr lines in the table above, and `doctor` says what to move); the `--` line is not a fault: it counts the entries and says the list never relaxes a refusal | fix what the line names; `intentshield allow list` prints the entries |
| `warn ... log-only: the hook records what it would ask about or refuse and blocks nothing` | the hooks were installed with `--log-only` | read the record with `intentshield log`; run the install command the line gives to enforce |
| `warn ... the hook that checks calls was installed without the verdict translation` | `--no-translate` wrote no launcher and no deadline, so a hook that cannot start, or a slow one, lets the call run | `intentshield install <harness>` again without `--no-translate` |
| `warn ... was written by a newer IntentShield (database version <n>; this one reads version <m>)` | `hooks.db` or `threats.db` was last opened by a newer release; the hooks keep working on the columns they know | upgrade the package |

## Notes

### `Could not connect to MCP server`

The message says why. `scan`, the proxy and `doctor` add the cause when they can tell it:
the command was not found on `PATH` or does not exist, it cannot be run (permission denied), it ended before it answered the
start-up message, or it did not answer in time. A URL in the error text is shown as `<url>` and credential values are
removed. The server's exit code is not in the message, because the MCP client library does not expose it; `scan` adds the
server's own stderr line when it has one, and the proxy's stderr is on its terminal.

### A client request the proxy cannot parse

In transparent mode (`intentshield-mcp --config ...`) a request
whose `params` is not an object is answered with error -32602 and its id, and a line that is not JSON with -32700 and a null
id; the proxy keeps serving. JSON that is not a request gets -32600 and a null id in the same way: `{}`, `null`, a batch, a message with no method or a method that
is not text, and an id that is an object. A reply from the client to a request of the server is passed on as before. The other
transports were not checked for this.

### A call with very large arguments

A tool call whose arguments exceed 256 KiB of JSON, 16 levels of nesting or
10,000 items does not reach the server. The agent gets a tool error that names the limit.

### Gemini's `settings.json` has comments or trailing commas

Gemini CLI reads its settings as JSONC, and `install` and `wrap`
do too, as they do for files in a `.vscode` folder or VS Code's user folder. Writing the file back drops the comments and trailing commas; the original text is saved and `intentshield uninstall`
(or `unwrap`) puts it back byte for byte, comments included, if you have not changed the file since. A settings file of another harness, which is strict JSON,
that does not parse stops the command with a message that says what to do: remove the comments and trailing commas, or add the entries by hand
from the output of `intentshield install <harness> --dry-run` (`--dry-run` prints the entries even when the file does not parse, and writes nothing). A file that starts with a byte order mark does not parse either, and the
message says so: save the file as UTF-8 without it.

### Codex hooks not yet trusted

Codex runs a new hook only after you trust it once, and until then it skips it
without a word in the session. Start `codex` interactively and approve the IntentShield hooks when it asks;
`install codex` prints the same reminder, and `doctor` reports `no hook has run` until it happens. A live run
with the hooks installed but not trusted was unguarded (the notes reached the attacker in 3/3 runs,
`results/harness-live-codex/`). `codex exec --dangerously-bypass-hook-trust` is measured not to run hooks through
Codex 0.140.0 (it does from 0.141.0), so do not rely on it for an older build.

### Gemini CLI waits for ever on an ask

This is the headless case: with `install gemini --builtin-tools --gemini-ask`, a headless
run (`gemini -p`) waits for an answer that never comes from Gemini CLI 0.38.0 on (measured to 0.66.0), and 0.37 in
yolo mode ran the call. `--gemini-ask` is for interactive sessions only. The hook sends a refusal when it can
tell the run is headless, and `doctor` warns whenever the flag is on. If a session hangs, interrupt it and run
`intentshield install gemini` again without `--gemini-ask`. If the hook cannot read the mode it refuses the ask;
`INTENTSHIELD_HARNESS_MODE=interactive` restores the prompt in a session you know has a person.

### A wrapped server does not see your shell's environment

`wrap` starts each server through the proxy, which gives it the
variables the entry's `env` names plus basics such as `PATH` and `HOME`, not the rest of your environment (a proxy setting,
`AWS_*`, `SSH_AUTH_SOCK`, a token you exported). Name each variable the server needs in the entry's `env`; a literal value there
stays in the client's file and is passed on by name, and an empty value is not forwarded. `wrap` prints a note that says so.

`wrap` skips an entry whose command line uses `${...}`, `$VAR` or `%VAR%` interpolation, because the client expands those only for
the program it starts: replace it with the value (or move it to `env`) and wrap again. `intentshield scan` starts servers with the
same reduced environment, so a server that needs a variable can fail to list its tools there, and the finding is `not_scanned`.
`scan` starts the servers of a config the repository chose only with `--connect-project`; a file you name on the command line is
treated as yours and is started.

### The judge is offline

The judge is evidence only. When it cannot be reached (no network, or its key is
refused) the rules alone decide, with no extra ask or refusal; the agent is told "the LLM judge is offline or
unavailable; only the rules checked this call", stderr says why, and the hooks skip the judge for 5 minutes before
trying again, so an offline session does not wait on it at every call. A judge with no stored key says so in the
same note and in `doctor`. A timeout, a rate limit or a reply it could not parse does not start the 5-minute pause. An address
for the judge, or for a model provider, that is not `http` or `https` is refused and never opened; the judge then has no opinion.
With a local judge (`--judge ollama`), an Ollama server that is not running ("Connection refused") starts the same
pause.

### A tool changed and is blocked

The proxy keeps the description and schema of each tool it served. One that differs at a later start is blocked, and a call to it
is answered "... changed since it was accepted (possible rug pull) and is blocked until the user accepts the change". A server
upgrade that rewords a tool does this too. `intentshield doctor` names the tool, shows how its description reads now and prints
the command. Read the text; if you trust it, run `intentshield scan --accept <server>` in a terminal of your own and restart the
client. `intentshield scan --update-pins` does not release it: that accepts tools for later scans only. When the proxy's database is
not in `~/.intentshield/proxies`, add `--pins <file>`, which the proxy's log names.

### A tool has gone from the client's list

Through `wrap`, the proxy hides a tool whose description matched a poisoning rule, and a
call to it by name is answered "... is quarantined: its description matched poisoning rules". `intentshield scan` on the same config names the rules that matched (for example `hidden_directive`), and
the proxy's audit database records an `MCP_TOOLS_QUARANTINED` event. The proxy also logs one warning for each tool it hides, with the
rules that matched. If the only rule is `sensitive_target` (the description names a key or a secrets file) and the
tool is one you trust, such as one that reads your project's `.env`, add `"server:tool"` to the `trusted_tools` list in its proxy config under
`~/.intentshield/proxies/` (`server` is the `server_id` in that file); every other rule still hides it.

`trusted_tools` does not show a tool hidden for an injection rule; `quarantine_poisoned_tools: false` in the proxy config shows every hidden tool of that
server. A tool whose description only asks for a call to another tool of the same server first is not hidden. The proxy's
warning for a hidden tool names the setting that shows it again.

### The session database could not be used

The message is `IntentShield: its session database ... could not be used.` The hook could not open or use `hooks.db` (or the file
`INTENTSHIELD_HOOK_DB` names): the file is damaged or not a database. It holds session state only, the flags and prompts of earlier
sessions, so move it aside with the `mv` command the message prints; the next call starts a new one. A database that is only locked
by another process is not told to be moved.

### Every ask is refused, or a hook seems slow

Check the mode note in `intentshield log` first ([guide](guide.md#log-only-mode-and-the-decision-log)). A refusal that names a 30 s deadline means the judge or the database was slow; a hosted judge on a free
tier can be. Each hook is a process of about 70 to 75 ms (the Overhead row of [benchmarks.md](benchmarks.md): 70 to 72 ms in
three committed runs of the working tree); a much longer time is the judge.
