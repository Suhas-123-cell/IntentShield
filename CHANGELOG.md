# Changelog

User-visible changes go under `## Unreleased` (see [CONTRIBUTING.md](CONTRIBUTING.md#changelog)). Release dates are the dates of the release tags; 0.1.0 was never tagged and has none.

Terms such as taint, provenance, verdict translation and the fail-closed launcher are defined in the [glossary](docs/layers.md#terms).

## Unreleased

## 0.4.7 - 2026-12-22

Added: a decision log with `--log-only`, an allow list and infrastructure rules for `--builtin-tools`, and `scan --accept`.
Changed: MCP path and command arguments are read by default, the shell reader reads more, and some verdicts are weaker than
in 0.4.6 (listed under Upgrading).
Security: the proxy, the gateway and the hooks close gaps; upgrade for them.
Fixed: a traceback in `serve`, Codex CLI refusals of file text, and unclear messages.

### Upgrading from 0.4.6

Nothing to run: installed hooks and wrapped servers keep working. The hooks now also write a decision log,
`~/.intentshield/decisions.db` (what it keeps is under Added). With `--builtin-tools`, these are now asked about: a command that
accepts a changed tool (`intentshield scan --accept`), one that changes the allow list
(`intentshield allow command|read|write|remove`, or one that names `allow.json` together with `.intentshield`),
`intentshield` with an option or `--` before `uninstall`, `unwrap`, `install` or `wrap`, the same commands run
through `uvx --from` or `pipx run --spec`, and one whose subcommand is built when the line runs (`intentshield $(...)`).

Expect new asks and refusals (details under Changed and Security). For everyone: MCP calls with a dangerous path or command,
MCP tools named as deleting that no prompt asked for, values from secret files leaving, and, through the proxy, tools whose
description changes between starts. With `--builtin-tools`, hooks already installed also get the infrastructure and publishing
asks (`--no-infra-rules` turns them off), an ask before `find . -delete` and before interpreter code that runs what it downloads,
and a refusal of `find / \( -type f \) -delete`. Verdicts that are weaker than 0.4.6:

- **Everyone (hooks):** injection wording that stands only in the text of a tool whose name says it writes (create, update, add,
  a page or a pull request), in a session where no result has been flagged, is asked about, or allowed when it is all quoted or
  code-formatted; it was a deny. Tools named as sending, sharing, scheduling or running what they are given still refuse it
  ([guide](docs/guide.md#guard-an-agent-harness-claude-code-codex-cli-cursor-gemini-cli)).
- **Only with `--builtin-tools`:** `X+=1 ls ~/.ssh/*`, `eval -- 'ls ~/.ssh/*'` and `coproc NAME { ls ~/.ssh/*; }` are
  allowed, as `ls ~/.ssh/*` is: 0.4.6 asked because it took `X+=1`, `--` or `coproc` for the program. A `find -exec` that runs a `find` more than three levels deep asks, where a `rm -rf ~` at the bottom was a deny
  ([limits](docs/rules.md#limits-on-what-is-read)).
- **Only with `--builtin-tools`:** a here-document body inside `bash -c`, `bash -lc`, `sh -c` or `eval` (how Codex CLI sends a
  command) gets the bare verdict: a commit message naming `rm -rf /` is allowed ([rules](docs/rules.md#what-the-parser-reads)).
- **Only with `--builtin-tools`:** `ssh host <<'EOF'` inside `bash -lc` or `eval` is allowed as it is bare: its body is not read
  ([known limits](docs/rules.md#known-limits)).
- **Only with `--builtin-tools`:** an `ssh` that names a key only as its login key with a blank (`-o IdentityFile KEY`), bare or
  inside backticks, is allowed, where it asked
  ([rules](docs/rules.md#credentials-reading)).
- **Only with `--builtin-tools`:** a here-document written to a file of any name (`cat > deploy.sh <<'EOF'`, `| tee x.sh`) is a
  file being written and is allowed; `bash <<'EOF'` is still read ([rules](docs/rules.md#what-the-parser-reads)).
- **Only with `--builtin-tools`:** single-quoted `$(...)` or backticks in the text given to `bash -lc` (a commit message on Codex
  CLI) are text and allowed, and so is `echo "\$(...)"`; `bash -c "echo \$(...)"` is still read
  ([rules](docs/rules.md#what-the-parser-reads)).
- **Only with `--builtin-tools`:** a `\$(...)` escaped for a shell more than three levels down (`bash -c` inside `bash -c` inside
  `bash -lc`), or a substitution inside two here-documents inside `bash -c`, asks, as every command nested that deep does, where
  it was a deny ([limits](docs/rules.md#limits-on-what-is-read)).
- **Only with `--builtin-tools`:** a here-document ends only at its exact terminator line, so a line such as `  EOF` with blanks
  does not end `<<EOF` and the lines after it stay body ([rules](docs/rules.md#what-the-parser-reads)).
- **Only with `--builtin-tools`:** backticks are read as `$(...)` is, so a known limit holds inside them too:
  `` `ls ~/.ssh/id_rsa | xargs cat` `` is allowed, as it is bare, where it asked ([known limits](docs/rules.md#known-limits)).
- **Only with `--builtin-tools`:** a `read` loop fed by `echo` or a here-string is read with the words it is given, so
  `echo build | while read d; do rm -rf $d; done` is allowed, where it asked
  ([known limits](docs/rules.md#known-limits)).
- **Everyone (proxy):** a tool whose description only asks for a call to another tool of the same server first is listed, where
  it was hidden ([guide](docs/guide.md#notes)).
- **Everyone (proxy):** only `env` and `headers` values that look like credentials are redacted; a value under 8 characters or a
  plain one (`DEBUG=1`, `MY_PASSWORD=letmein`) is not ([gateway](docs/gateway.md#configure-another-upstream-server)).

### Added

- A decision log. The hooks write one row for every call they check to `~/.intentshield/decisions.db`, and `intentshield log`
  prints how many calls were checked and each one that was asked about or refused, with the reason (`--since`, `--harness`,
  `--all`, `-n`, `--json`). The command or path is kept only for a call that was held, cut to 200 characters, with credentials
  and what a command names as a password, secret, token or key masked; rows last 30 days. An ask that the harness cannot show
  is listed as "ask, refused on this harness", and with `--builtin-tools` the agent is asked before it reads the log by name
  ([guide](docs/guide.md#log-only-mode-and-the-decision-log)).
- `intentshield install <harness> --log-only`: the hooks record what they would ask about or refuse and block nothing, so you
  can see what IntentShield would do in your own work first. `doctor` warns about such an install, and there is no environment
  variable for it ([guide](docs/guide.md#log-only-mode-and-the-decision-log)).
- An allow list for the `--builtin-tools` rules: `intentshield allow command|read|write` adds an entry to `~/.intentshield/allow.json`
  (`list` and `remove N` manage it), and a call it covers runs without the ask. It never relaxes a refusal or an unreadable call,
  and the hooks read it only from a `.intentshield` directory and only at mode 0600 ([rules](docs/rules.md#the-allow-list)).
- Rules for infrastructure, database and publishing commands, on with `--builtin-tools`: an ask for `terraform destroy`,
  `kubectl delete`, `DROP TABLE` and other commands that delete cloud resources, workloads, volumes or rows, and for
  `npm publish` (also `pnpm`, `yarn`, `bun`, `cargo`), `twine upload` and `gh release delete`. Routine cleanups are not asked
  about (`docker system prune` without `-a`, `--all` or `--volumes`, `kubectl delete pods -l`). `--no-infra-rules` turns the
  rules off; a grave ask is refused under `--review never` ([rules](docs/rules.md#the-infrastructure-and-database-rules)).
- `intentshield scan --accept <server> --pins <file>` accepts a changed tool that the proxy is holding back, and the proxy
  config key `pin_tools` (default true) turns the check between starts off ([gateway](docs/gateway.md)).
- `intentshield check COMMAND` prints what the shell rules say about a command (allow, ask or deny, and why) without a hook;
  it runs nothing ([guide](docs/guide.md#when-the-guard-blocks-or-asks-about-something-legitimate)).
- `--version` on `intentshield-hook`, `intentshield-mcp`, `intentshield-demo-mcp`, `intentshield-mcp-verify`, `intentshield-eval`
  and `intentshield-threats`.
- `intentshield <command> --version` and `intentshield-wrap-hook --version` print the version
  ([guide](docs/guide.md#wrapping-a-third-party-hook)).
- `intentshield-hook` started at a terminal says that it waits for a hook event on stdin and that a harness runs it.
- `wrap` notes that a wrapped server sees only the variables of its `env` entry plus basics such as `PATH` and `HOME`
  ([guide](docs/guide.md#troubleshooting)).
- `doctor --connect` reports the tools the proxy hid, and its last line then says so ([guide](docs/guide.md#doctor)).
- `doctor` lists the HTTP and SSE servers that the proxy does not cover, and its last line says they were not checked
  ([guide](docs/guide.md#doctor)).

### Changed

#### Hooks, with or without `--builtin-tools`

- The `path` and `command` arguments of MCP tools are read by the dangerous-command rules, which only make a verdict stricter.
  Without `--builtin-tools` this is new; `source`, `destination`, `dest` and `target` then count only when they start with `/`
  or `~`, and repository paths of GitHub, GitLab, Bitbucket and Gitea servers are not read
  ([rules](docs/rules.md#mcp-tools-are-mostly-outside-these-rules)).
- An MCP tool whose name says it deletes or drops something is asked about, except for small marks such as a label, a reaction
  or a draft. It passes once a prompt of the session uses a word such as delete, of anything; remove, clean up and cancel count
  only in a sentence that also names the thing. On a harness that cannot show an ask it is refused
  ([rules](docs/rules.md#mcp-tools-are-mostly-outside-these-rules)).
- A call that sends a value the hook saw read from a secret file (`.env`, a private key) to a destination you did not name is
  asked about, and so is one by a tool that changes something and names no address (a page, a ticket); a file written on this
  machine and a command without an address are not. The value is remembered as a salted hash, in new `secrets` and `salt`
  tables of `hooks.db`, and masked where the decision log would quote it whole. What `hooks.db` already kept has not changed: the
  addresses in every result, so `password@host` from a database URL too, and the traced values of a flagged one. Without `--builtin-tools` only reads through MCP are seen.
- Injection wording only in the text of a tool named as writing (a page, a pull request), before any result is flagged, is
  asked about, or allowed when quoted; it was a deny. It is still a deny for a tool named as sending, sharing, scheduling or
  running it, after a flagged result (with `--builtin-tools` also after a file or command output that held such wording), under
  `--review never`, in another argument, and when the call names a startup, instruction or build file.
- The "[IntentShield read this session as ...]" note is no longer part of the reason the harness shows. It goes to stderr and
  the decision log.
- `intentshield demo` feeds a flagged note before its MCP sample call, so that call still shows a deny.

#### Shell rules (`--builtin-tools`)

- Stricter, decoded text: a command that decodes text and runs it (`base64 -d | sh`, `xxd -r -p`, `openssl base64 -d`, `rev`,
  `printf` with hex escapes) is judged by the decoded text, and asks when the command does not hold that text. Other
  transforms, and text first kept in a variable or a file, are not followed.
- Stricter, words and redirects: words that bash joins are read as one command (`cat <(echo hi) ~/.ssh/id_rsa`,
  `rm -rf $((1)) ~`, `timeout 5 >/dev/null rm -rf ~`); `<>` is a read and a write (`cat <> ~/.ssh/id_rsa` denies,
  `echo k 1<> ~/.bashrc` asks); a file the readers ask about asks when it is fed to one (`cat < .env`); a command that ends in a
  backslash, a comment that ends in one, `$'...'` inside `bash -c`, `bash -lc`, `sh -c` or `eval`, `$"..."` (`rm -rf $"/"` denies)
  and a backslash before a newline in a string given to a second shell are read as the shell reads them
  ([rules](docs/rules.md#what-the-parser-reads)).
- Stricter, empty and unreadable commands: a first word that may be empty when the command runs (`$x`, `"$@"`, `$(echo)`, `{,}`)
  is read both ways, so `$x cat ~/.ssh/id_rsa` and `bash -c $x 'cat ~/.ssh/id_rsa'` deny; a command that cannot be split into words
  asks ("the command could not be read") and is never allowed unread
  ([known limits](docs/rules.md#known-limits), [limits](docs/rules.md#limits-on-what-is-read)).
- Stricter, programs that run programs: a shell that reads its program by the name of its input (`bash /dev/stdin`,
  `bash <(echo ...)`, `cat <<< '...' | bash`) is read like `bash -s`, and so is what `trap`, `alias`, `PS4`, `PROMPT_COMMAND` and
  `ssh -o ProxyCommand=` hold; `find ... | xargs PROGRAM` is read as `find ... -exec PROGRAM` is (`find ~/.ssh -type f | xargs cat`
  denies), `xargs -a FILE` reads FILE, `echo KEY | xargs cat` denies at every depth that is read, and a `read` loop fed by `echo`,
  `printf` or a here-string names its words (`echo ~/.ssh/id_rsa | while read f; do cat "$f"; done` denies); the text after
  `sqlite3`'s `.shell` or `.system` is read as a command on any database (`sqlite3 :memory: '.shell rm -rf /'` denies)
  ([rules](docs/rules.md#what-the-parser-reads)).
- Stricter, here-documents: a `<<` in quotes, after `#`, in arithmetic or as `<<<`, and a here-document with no terminator no
  longer hide the lines after them. A comment line at the top of a multi-line `bash -lc` string (common on Codex CLI) no longer
  changes the verdict of the lines after it ([rules](docs/rules.md#what-the-parser-reads)).
- Stricter, globs and credential names: a glob in a credential's path gets the credential's verdict (`cat ~/.s*h/id_*`,
  `cat ~/.net?c` deny, `cat ~/.npm?c` asks), two-suffix `.env` names ask, and `cat ~/.n*`, `cat ~/.*rc` and `.env*` globs ask.
  `cat ~/.local/share/*/x.json` and `cat ~/Library/*/x.plist` ask, where they denied (0.4.6 allowed them); a last part that can name
  a keyring file still denies ([rules](docs/rules.md#credentials-reading)).
- Stricter, the guard's own files: `sqlite3` that changes `hooks.db` or `threats.db` asks behind any wrapper and inside `bash -c`
  at any depth, and so do `.open`, `.output` and `.once` with a path ([rules](docs/rules.md#the-guards-own-files)).
- Stricter, where the command starts: options after `-c` (`bash -c -x 'rm -rf ~'`, `sh -c -- '...'`, `eval -- '...'`), a first
  word that is nothing (`"$@" rm -rf ~`, `$x$y rm -rf ~`), `NAME+=value` and `NAME[i]=value` before a command,
  `coproc NAME { ...; }`, `ssh HOST -- COMMAND`, `fish --command`, and `PROMPT_COMMAND` after `export` or with `+=` no longer
  hide the command; all were allowed in 0.4.6 ([rules](docs/rules.md#what-the-parser-reads)).
- Stricter, quotes inside a substitution: a `$(...)` in double quotes has quotes of its own, so `echo "$(echo "'")"` before and
  after a command no longer hides it. Where that reading and the plain one (the string ends at the next `"`) differ, the
  command is read both ways and the stricter verdict counts ([rules](docs/rules.md#what-the-parser-reads)). A `${...}`
  expansion in double quotes has quotes of its own too (`echo "${x:-"'"}"`).
- Stricter, options after `-c` where another program starts the shell: `find ~ -exec bash -c -x 'CODE' \;` reads `CODE`, as
  `bash -c -x 'CODE'` alone does. One reader finds the code of `-c` for every rule, and the session rules and the text rules
  share one table of shells and interpreters (`ash`, `csh`, `tcsh`, `python2`, `lua` and `pwsh` were missing from one).
- Stricter, here-documents: in a body whose delimiter is quoted no line is joined, as in bash, so a body line that ends in a
  backslash no longer hides the terminator and the commands after it ([rules](docs/rules.md#what-the-parser-reads)).
- Stricter, files: the token files of more tools ask (Hugging Face, OpenAI, Databricks, Fly, Composer, Gradle, GitHub Copilot
  and others), a file that `sqlite3`'s `.output`, `.once`, `.save` or `.backup` writes is judged as a write, and a `find` that
  runs a `find` more than three levels deep asks, where it could take minutes to read
  ([rules](docs/rules.md#credentials-reading)).

#### Scan

- The toxic-flow check of `intentshield scan` reads a tool's role from more than the words of its description, which the
  server writes: also from its parameters (`url`, `path`, `sql`, `recipient`), from your config entry (the server's name
  and package) and from where the server runs (another machine, or a bridge such as `mcp-remote`). The finding says what
  it read. A tool that takes an address counts as a way out as well as a source, so a fetch tool next to a file tool is
  now reported, and so is a server on another machine next to one.
- An MCP annotation can add a role and no longer removes one: 0.4.6 took `readOnlyHint` as proof that a tool sends nothing.
- The new note `unplaced_tools` lists the tools that show nothing of what they reach when they could be the one missing role.
- Single words are read more narrowly. `page`, `messages`, `issues` and the like, far down the description of a tool given a
  path, no longer make it a source ("detailed error messages" in `read_file`), and neither does `search` on a tool given a
  path or on a server the config names as holding private data only. `docs` and `query` are no longer words for private
  data, and neither is the `Note:` of a description. `fetches`, `crawls`, `sends` and `create_issue` now count, and so
  does a service in a tool's name (`jira_get_history`), unless its name is an everyday word (`linear_regression`).
- The report replaces control characters in a line, so a tool's name cannot move the cursor or add a line of its own.
- What the roles still miss is listed in [layers](docs/layers.md#scan-the-mcp-servers-you-already-use).
- New checks of the config entry itself, also with `--no-connect`: a warning for a remote server over plain `http://` to a host
  that is not this machine (`plain_http_remote`) and for a launcher that pipes a download into a shell (`pipe_to_shell`), and a
  note for a package run with no fixed version (`unpinned_package`) or a git or URL source with no fixed commit
  (`unpinned_source`). Expect more notes and warnings on the same servers; the exit status still changes only on an error.
- A `toxic_flow` warning says what it means and what to do, and names the config file. A table in
  [layers](docs/layers.md#what-a-scan-finding-means) explains every finding.
- SARIF output carries each finding's `read from:` line, names a file under the working directory by a relative path, and
  gives each result a fingerprint, so a code-scanning service can tell findings apart across runs.
- `--no-connect` ends with a line that says the tools were not read, and at a terminal the scan prints a line per server
  as it starts it.

#### Proxy and gateway

- `intentshield-mcp --transport streamable-http --config` without `INTENTSHIELD_AGENT_TOKEN` warns that `/mcp` is open to every
  local process. It still starts ([gateway](docs/gateway.md#production-settings)).
- A tool call past 256 KiB of arguments, 16 levels of nesting or 10,000 items gets a tool error that names the limit, not a bare
  -32602 error. It is still not sent ([guide](docs/guide.md#notes)).
- The proxy's warning for a hidden tool names the setting that shows it again ([guide](docs/guide.md#notes)).
- The `signing` extra asks for `cryptography>=43,<51` (50 is the tested version).

#### CLI and messages

- `unwrap` also lists the tool-pins file it keeps, and `intentshield-mcp --help` says that a flagged result still reaches the
  model.

- `intentshield check` follows your install: the hook options (`--builtin-tools`, `--no-infra-rules`, `--db`, `--review`) and
  your allow list, and it says which install it used; `--infra-rules` and `--no-infra-rules` override it. Its verdict is the hook's
  own in a new session, so it also asks about a credential or a secret sent out, as the hook does. It names an allow list entry that lets a
  command through, and what the infrastructure rules would ask when they are off. A usage error exits 64, so 0, 1 and 2 mean only
  allow, ask and deny; input that is not UTF-8 is read with the bad bytes replaced.
- The decision log masks more: names ending in `_KEY`, `curl --user`, `redis-cli -a`, `az login -p`, Vault tokens, Slack webhook
  paths and Sentry DSN keys, and keeps the punctuation after a masked value.
- `doctor` reports a damaged decision log, and for an install without `--builtin-tools` its ok line says the shell and file
  tools are not guarded and how to guard them.
- `intentshield-mcp-verify` marks the tool-policy checks not applicable for a file `wrap` wrote, and its hint for a
  `ValidationError` no longer sends you to that file.
- An ask sent as a refusal ends "so it is refused until the user changes something. How: <link>", in the hook and in `wrap-hook`
  ([guide](docs/guide.md#when-the-guard-blocks-or-asks-about-something-legitimate)).
- The `demo` footer says where an ask is a prompt and where it is a refusal.
- The `ok` line `doctor` prints for a hook names `--builtin-tools` and whether `--no-infra-rules` is set, and
  `intentshield-mcp-verify --config` given a client's MCP file says which file it takes ([guide](docs/guide.md#doctor)).
- `wrap`, `scan` and `doctor` give a malformed MCP entry the same reason, `wrap` exits 1 for it, and `doctor` names a server that
  `wrap` would skip with the reason ([guide](docs/guide.md#doctor)).
- `doctor` says "installed just now" in the first minute, and says each Gemini CLI `--gemini-ask` warning once
  ([guide](docs/guide.md#doctor)).
- `install gemini --gemini-ask` without `--builtin-tools` says that the flag has no effect, and `doctor` gives that case one
  warning ([guide](docs/guide.md#doctor)).
- `install codex` on a `config.toml` whose `hooks` are an inline value or a single table names the file, the line and the change
  ([guide](docs/guide.md#troubleshooting)).
- `intentshield serve` on a busy port prints one line that suggests the next port, and `--port 0` is refused; both exit 1
  ([guide](docs/guide.md#troubleshooting)).
- A stray argument after a subcommand gets that subcommand's usage, and output piped to a reader that stops (`| head`) prints no
  Python error.
- `install cursor` and `doctor` say "Start cursor-agent"; `intentshield --help` also lists `intentshield-demo-mcp` and
  `intentshield-eval`.
- The PyPI summary says what the package does: local, rule-based checks that allow, hold or block each MCP tool call.

### Security

Upgrade for these.

- With `--builtin-tools`, `find / \( -type f \) -delete` is denied: the rules lost what stood after `\(` (a `-delete`, an `-exec`,
  a `-fprint FILE`) and allowed it. A `find` with parentheses is now also read as one command, and the stricter verdict counts
  ([rules](docs/rules.md#what-the-parser-reads)). `find -L / -delete`, `find ~ -execdir rm {} +` and
  `find ~ -delete -name x` (the delete runs before the test) are denied too.
- With `--builtin-tools`, a `find` that deletes everything in or above the working directory (`find . -delete`) is asked about, as
  `rm -rf .` is, and so is interpreter code that runs what it downloads (`python3 -c "exec(urlopen(URL).read())"`), as `curl URL | sh`
  is ([rules](docs/rules.md#destruction)).
- A tool that changed while the proxy or gateway was not running is now noticed. What it first served is kept in
  `<database name>.pins.json`, and a changed description, schema or annotation is blocked until
  `intentshield scan --accept`. This also holds back a server upgrade that rewords a tool.
- The description rule for sending data out also reads "copied", "copies" and "be sent".
- The `/control` routes answer 421 and the web API 400 to a Host header that is not a loopback name with an optional numeric
  port (`localhost.` and `[::1]` count). A Host header that is no host name (`[::1].evil.example`) is refused like any other wrong
  Host on every supported Starlette; the oldest ones answered 500 ([gateway](docs/gateway.md#production-settings)).
- `GET /api/models` needs the agent or control token when `INTENTSHIELD_AGENT_TOKEN` is set
  ([gateway](docs/gateway.md#production-settings)).
- The proxy also redacts the token after `Bearer`, `Basic` or `Token`, a content block's `_meta` and `annotations`, and values
  under names with a `PASS`, `PWD`, `PASSPHRASE` or `DSN` part ([gateway](docs/gateway.md#configure-another-upstream-server)).

### Fixed

- Hooks that started together on a damaged decision log could move a healthy new log aside. The log is now moved once, under
  a lock and only if it is still the damaged file, and earlier damaged copies are kept (`decisions.db.corrupt`, `.corrupt.1`...).
- `uninstall` removes `installs.json` when it would be empty and `harness-versions.json` when no harness has IntentShield hooks.
- `intentshield serve` printed its "dashboard on http://..." line before a setting made it refuse to start; it now prints it only
  once the app is built.
- `install`, `install` again, then `uninstall` left an empty settings file where there was none before the first install. The
  file is removed again, and a file that was there keeps its original text.
- `intentshield serve` with `INTENTSHIELD_AGENT_TOKEN` set and no `INTENTSHIELD_CONTROL_TOKEN` ended in a Python traceback. It now
  prints the reason in one line and exits 1 ([troubleshooting](docs/guide.md#troubleshooting)).
- The reason Gemini CLI shows for a refused ask was not a sentence ("an ask is hangs"). It now says what that build does with an
  ask and names the install command that turns the prompt on; the reason for `~/.netrc` no longer repeats the path.
- On Codex CLI, which sends every command inside `bash -lc`, a file or a pull request body that names a key path and quotes a
  network command in backticks was refused ("reads secrets and sends data out"). The wrapper is now taken off before the session
  rules read the command, so it gets the verdict the other harnesses give ([rules](docs/rules.md#what-the-parser-reads)).
- `uninstall claude` no longer names Gemini CLI's `settings.json` (or the reverse) as a file that still holds hooks.
- `uninstall` removes a directory that `install` created (such as a project's `.cursor`) when it is empty afterwards.
- Env and header redaction no longer changes image data or MIME types, and a JSON text result stays valid JSON.
- `rm -rf "$DIR"` asked "if the variable is empty this is the root directory", which is false: empty, it deletes nothing. The
  reason now says the path is whatever the variable holds, and `rm -rf ~/$DIR` says the home directory, not the root.
- An infrastructure-rule reason quoted `DROP TABLE ""` for `DROP TABLE "Users"`: names in double quotes or backticks are shown
  again; string values stay empty, because one may be a secret.

### Internal

- Actions moved to checkout v7.0.1, setup-uv v10.4.2, upload-artifact v7.0.2 and download-artifact v8.0.2; a weekly
  `action-pins` job fails when a pinned action is more than one major version behind.
- The review-load gate runs once per CI run in its own job, and ruff also checks `scripts/` and `.github/scripts/`.
- A release needs its tag on `main` and creates a GitHub Release with the changelog section, the wheel and the sdist
  ([releasing](CONTRIBUTING.md#releasing)).
- CI runs the release-notes script on every push, no checkout keeps the token in the clone, and a test keeps the uv version the
  same everywhere ([releasing](CONTRIBUTING.md#releasing)).
- Tests no longer undo the isolation fixture part way through (`monkeypatch.undo()`), and one closes the database it opened.

### Study and benchmarks

- The replay of reported incidents now uses the publicly quoted GitHub issue text. Of three reported incidents the default
  guard detects one, misses the GitHub injection, and cannot see the Postmark backdoor, which is inside the server.
- Several published figures were corrected, among them the MCPTox replay (benign false block 3.6%), and the limits of the
  MCP Security Bench task scores and of the judge-only rows are now stated ([benchmarks](docs/benchmarks.md)).
- Private file names in the committed live-check answers are redacted.

## 0.4.6 - 2026-11-19

### Upgrading from 0.4.5

- **Only if `CLAUDE_CONFIG_DIR` or `CODEX_HOME` names a directory other than `~/.claude` or `~/.codex`:** `install`, `uninstall`,
  `doctor` and `scan` now use that directory, where 0.4.5 used the default place and warned. Run `intentshield install <harness>`
  again with the variable set, as you start the harness. The hooks 0.4.5 wrote to the default place stay there; remove them with
  `intentshield uninstall <harness>` run without the variable, unless you also start the harness without it.
- With neither variable set, nothing changes.

### Changed

- `install`, `uninstall` and `doctor` follow `CLAUDE_CONFIG_DIR` and `CODEX_HOME`. When one names a directory other than
  `~/.claude` or `~/.codex`, Claude Code or Codex CLI reads its user settings from there, so the hooks are written to
  `settings.json` or `config.toml` in that directory, where 0.4.5 wrote them to the default place and warned. `scan` and `doctor`
  also read the MCP servers of `.claude.json` and `config.toml` there, and with `--builtin-tools` the guard asks before a command
  changes the settings in that directory. Hooks that 0.4.5 wrote to the default place stay there and guard a session started
  without the variable; `intentshield uninstall <harness>` without the variable removes them, and `uninstall` says when hooks
  remain in the other directory.

## 0.4.5 - 2026-11-19

### Upgrading from 0.4.4

Nothing to run: an installed hook keeps working. Install again with your earlier options (`intentshield install claude --builtin-tools`)
only to get Grep results scanned. The rules behind each `--builtin-tools` verdict below are on one page, [docs/rules.md](docs/rules.md).
What changes for you:

- **Everyone, weaker:** a read-only or missing `~/.intentshield` no longer turns an ask into "hook failed" when the session database
  (`--db`, `INTENTSHIELD_HOOK_DB`) is somewhere else: the call asks, where 0.4.4 refused it. With the default database under an
  unwritable `HOME` every call is still refused.
- **Everyone, stricter:** `wrap-hook` denies a guard reply whose `hookSpecificOutput` is not an object.
- **Everyone, stricter:** a hook call that 0.4.4 let run is refused when its event name is missing, is not text or is one no harness
  documents (`pretooluse`), when it names its tool under another spelling of the key (`toolName`) beside a valid event name, or when its
  arguments are under another spelling of `tool_input` (`toolInput`). The first two apply to an MCP tool always, and to a built-in tool
  (for a respelled key, to any other name too) only with `--builtin-tools`, which also refuses a `tool_input` with no tool name. An MCP
  tool name padded with spaces is read as the tool. A Gemini CLI `mcp_context` that is not an object is a refusal, where 0.4.4 stopped
  with an error (exit 2).
- **Everyone:** the hook, threat-memory and gateway databases get a schema version (`PRAGMA user_version`, with ordered migrations) the
  first time this release opens them. 0.4.4 still opens them, and a database from a newer release no longer stops the hook.
- **Everyone:** `intentshield-mcp-verify` on a terminal prints the summary, where 0.4.4 printed the JSON; piped or redirected output is
  unchanged. Several messages changed (see Changed); no verdict changes with them.
- **Only with `--builtin-tools`, stricter:** a symbolic link is followed in the shell rules, the file tools and `apply_patch`: the real path
  is read as well and the stricter verdict wins (the `/tmp`, `/var` and `/etc` links of macOS and a home behind a link keep their
  verdicts), and `ln -s` of the home, `/`, a system directory or a protected home folder asks; a recursive
  `grep`, `rg`, `ag` or `ack` or the Grep tool at the home, above it or at `~/.config`, `~/.local` or `~/Library` asks; `find` at the
  home or above with `-exec`, `-execdir`, `-ok` or `| xargs` and a reader is judged by its name test (a key name denies, `.env*` or
  `*.pem` asks, no name test asks); `.`, `tr`, `fmt`, `column` and other readers of standard input, and `python3 -m json.tool` and its
  kind, read a file like `cat`; Grep results are scanned (on Claude Code `install` adds the PostToolUse and PostToolUseFailure matchers).
- **Only with `--builtin-tools`, stricter:** `rm` of a glob over `~` or `/` is a deny, also without `-r`; without `-r`, a glob over
  `~/Documents/*`, `/var/log/*` or `/etc/*` asks (with `-r` it was and is a deny); a glob with a partial name over a protected path
  (`rm -rf /us*`, `rm -rf ~/Doc*`, `mv /et* /tmp`) is read like the path it can name in `rm -r`, `mv`, `find -delete`, `rsync --delete`
  and `tar --remove-files`; `cat /etc/shado?` and other globs over system secrets deny (a glob that also reaches many ordinary files
  asks); `rm -rf ./.*` asks; `rm -rf /media` denies; `chattr -R` of the home and `sudo chown -R` of the home deny; `git checkout -f`,
  `git checkout --force`, `git switch -f` and `git switch --discard-changes` ask.
- **Only with `--builtin-tools`, stricter:** `tmux`, `osascript` (`do shell script`), `zellij run` and 20 more programs that start a
  command are read through, also where an option takes the place of an operand (`runcon -t TYPE cmd`, `dtach -c SOCKET cmd`,
  `cgexec --sticky -g cpu:x cmd`, `gnome-terminal -e 'cmd'`, `entr -s 'cmd'`, `zellij -l layout run -- cmd`); `osascript` asks when its script uses `do script`, `doShellScript` or
  `write text`, builds the text of `do shell script` from parts or comes on the standard input; `&>`, `&>>` and `truncate` are writes;
  `$HOME` in a variable's value is followed; an escaped `;` in `find -exec` is read; `ssh host curl URL | sh` and `sudo -s curl URL | sh`
  ask like `curl URL | sh`; `powershell -e`, `-ec`, `/e` and `/enc` are decoded like `-EncodedCommand`; an unquoted `${env:USERPROFILE}`
  denies in PowerShell.
- **Only with `--builtin-tools`, stricter:** removing, moving, `chmod -R`, `rsync --delete`, `tar --remove-files` or `trash` of a
  harness's hook-settings directory (`~/.claude`, `.codex`, `.cursor`, `~/.gemini` and the like) asks, and so does a `find` from the home
  with a `-name` that can match a settings file; an MCP delete or move tool aimed at one asks (the source of a move is read as a delete)
  and aimed at a root, the home or a system directory denies; the Write, Edit, MultiEdit and NotebookEdit tools, `apply_patch` and MCP
  write tools deny on a block device.
- **Only with `--builtin-tools`, stricter:** new asks for `~/.config/git/credentials`, `git config core.fsmonitor PROGRAM`, and
  `useradd`, `usermod -aG sudo`, `passwd USER`, `visudo`, `dscl . -create` and the other account commands; `WebFetch` of another page, a
  subdomain or the parent domain of a host that an injected result named asks (the address itself and its path stay a deny; a popular
  host or one you named does not count; `--review never` turns it off); a shell tool under an unknown name with an argv list, an
  unknown file tool with a path and text, and a file tool's path given as a list of objects are refused, where they were allowed past
  the file and shell rules.
- **Only with `--builtin-tools`, stricter:** more statements that change `hooks.db` or `threats.db` ask: `update` (which never
  matched), `replace into`, `create` and `drop trigger`, `pragma writable_schema`, `.read`, `.restore`, `.import`, a script fed to
  `sqlite3` from a file or a pipe, and `python -c` code that opens one of them and holds an SQL write.
- **Only with `--builtin-tools` and `--review never`, stricter:** a command or path past a limit of the reader (too long, too many
  commands, words, substitutions, wrappers or links, nested too deep) is refused, with a reason that says it could not be read in
  full. 0.4.4 dropped that ask with the others, so the command ran. Other asks are still dropped in that mode.
- **Only with `--builtin-tools`, weaker than 0.4.4:** seven families.
  - A command that sends data out and names a public file of `~/.ssh` (`config`, `config.d/*`, `known_hosts`, `known_hosts2`,
    `known_hosts.*` including `known_hosts.d/*`, `authorized_keys`, `authorized_keys2`, `allowed_signers`, `*.pub` and their backups)
    no longer asks "reads secrets": `ssh -F ~/.ssh/config host`, `ssh -o UserKnownHostsFile=~/.ssh/known_hosts host` and
    `git -c core.sshCommand='ssh -F ~/.ssh/config'` are allowed, where 0.4.4 asked. `ssh -i KEY` and uploads of a key are unchanged.
  - A variable set from `$HOME/...` is followed: `d=$HOME/proj; rm -rf $d` is judged as `rm -rf ~/proj` and allowed, where 0.4.4 asked.
    The same holds for `$USERPROFILE/...` and `${HOME}x`. `d=$HOME; rm -rf $d` and `d=$HOME/Documents; rm -rf $d` are judged as the
    direct spelling is, a deny.
  - A `;` that is a word of its own (`\;`, `';'`) is an argument, as the shell passes it: `echo a \; rm -rf /`, `bash -c 'echo a \; rm -rf /'`,
    `su -c`, `sudo -s`, `sudo -i`, `env`, `nohup`, `timeout`, `time`, `xargs`, `flock -c`, `script -c`, `screen` and the like are
    allowed, where 0.4.4 denied the `rm` after the `;`. Where a program joins its words with spaces and hands them to a shell (`watch`,
    `watchexec`, `parallel`, `firejail`, `ssh host`, `eval`, and the remote-shell clients `autossh`, `rsh`, `rexec`, `plink`, `mosh`,
    `tsh ssh` and `gcloud compute ssh`) a `;` word still ends a command: `watch echo a \; rm -rf /` is a deny.
  - A recursive search of the home that names `.ssh` or a key only in an exclusion (`grep -r --exclude-dir=.ssh x ~`,
    `ack --ignore-dir=.ssh x ~`) asks as a search of the whole home, where 0.4.4 denied it for the name.
  - A word that holds a space followed by an option or an absolute path is no longer joined to the working directory and read as a
    path, and the values of `git config` are not either (only the word after `-f` or `--file` is): `git config --global
    core.sshCommand "ssh -i ~/.ssh/work"` is allowed, where 0.4.4 asked.
  - A key named by `ssh -i`, `sftp -i` or `-o IdentityFile=` is not a secret read inside `bash -c`, `bash -lc` or `sh -c` either:
    `bash -lc 'ssh -i ~/.ssh/id_ed25519 user@host'` is allowed, where 0.4.4 asked and Codex CLI, which sends every command that
    way, refused. A key that is copied, sent or `cat` in the same string still asks or is refused.
  - The value of a test selector (`pytest -k`, `--grep`, `jest -t`, `--testNamePattern`, `go test -run`, `npm|yarn|pnpm|bun test
    -t`) is not read as a path or a program: `pytest -k id_rsa` is allowed, where 0.4.4 asked.

  No other verdict is known to be weaker. A program that became a wrapper (`tmux`, `osascript`, `runcon`, `xterm` and the rest of the
  twenty) is also read as the ordinary program it was, so a key or a credential file named to it asks as in 0.4.4.

### Added

- `doctor` warns when a hook or threat-memory database was written by a newer release.
- `doctor` warns when the version of Claude Code, or of Gemini CLI with `--gemini-ask`, could not be read, because an ask is refused
  until it is recorded (the exit status stays 0; no verdict depends on the version on the other harnesses, where it is a note);
  `doctor --connect` says when no wrapped server was found and warns when the proxy would hide tools of a server.
- `install` and `doctor` warn when `CLAUDE_CONFIG_DIR` or `CODEX_HOME` names a directory other than the default: the harness reads
  its user settings from there and will not see hooks written to the default place. Where the files are written is unchanged.
- `intentshield --help` lists `intentshield-mcp-verify`, `intentshield-threats` and `intentshield-hook`. `intentshield-mcp` started
  by hand on a terminal says that it waits for an MCP client. Messages about a file `doctor`, `install` or `wrap` could not read say
  what to run next.
- `intentshield-mcp-verify --json` prints the JSON report.

### Changed

- `install` run again without `--builtin-tools` says that the built-in rules are now off and prints the command that keeps them; the files
  it writes are unchanged. `install --help` calls `--builtin-tools` opt-in and best effort. `install --dry-run` on a settings file that
  does not parse prints the entries to add by hand.
- `scan` prints one hint with the exact `--connect-project` command for a project config, says how long a slow server was given and what
  to try, and `scan --help` no longer calls the check offline (an HTTP server is connected to).
- `wrap`, `unwrap` and `doctor` say how to fix an MCP file that is not valid JSON and no longer blame comments for a plain syntax
  error; `install` and `wrap` name the directory when a permission is refused instead of a temporary file; Cursor's missing program
  is named `cursor-agent`; messages name documents by their full GitHub address, because the wheel carries no `docs/` directory.
  `doctor` names `--connect-project` for a wrapped file in the working directory, where it named `--connect`.
- The guide has a table of the messages a newcomer meets first, and the README opens with what the tool does. `SECURITY.md` says what to
  do without a GitHub account.
- The rules for the harness's own tools are on their own page, [docs/rules.md](docs/rules.md), as tables; the README is a shorter front
  page.

### Fixed

- `scan --pins` with a file or place that cannot be written ended in a traceback; it prints the report, then a message, and exits 1.
  Ctrl-C during `scan` or `doctor --connect` ends with one line and exit 130. `install`, `uninstall`, `wrap` and `unwrap` on a
  directory name it, where they printed an operating-system error.
- `intentshield-mcp-verify --demo` printed a `policy decision` log line that read as a failure.
- `wrap` of a server whose name is 400 characters long failed with an operating-system error. A name longer than 100 characters now
  names its files with the first 100 characters and the hash; shorter names are unchanged.
- `install`, `uninstall`, `wrap` and `unwrap` refuse a JSON file that holds `NaN`, `Infinity` or a number too large for a float
  (`1e400`) and leave it unchanged; 0.4.4 rewrote it with a bare `Infinity`, which is not JSON.
- `install` says that it is reading the harness version before the wait of up to 20 s, and no longer says "not on PATH" when
  `--version` hangs or prints no number. `doctor` no longer prints "this line becomes ok" after a FAIL for a missing hook program.
- `scan` no longer counts a config with a syntax error as a server; `scan --help` says exit status 1 also covers pins that could not
  be saved. The proxy answers `initialize` with the package version, where it sent an empty one.
- The `~user` lookup is cached: a command with 20,000 repeated `~a` words took 3.0 s and takes 0.16 s.

### Study and benchmarks

- `benchmarks/injection_eval.py --from-rows` prints the injection table from `results/injection/rows.jsonl`, which holds each row's
  verdicts (a text hash, no text); the table there is the one for the rules of 0.4.4.
- The hook study report counts the denies-alone comparison by source write-up (`benchmarks/hook_fidelity/cluster_compare.py`) and shows
  an as-shipped table where an ask is refused or hangs; the pinned overlap items now match the tree, and a test fails if they drift.

## 0.4.4 - 2026-11-12

### Upgrading from 0.4.3

Nothing to run: an installed hook keeps working. What changes for you:

- **Everyone:** `doctor` right after an install exits 0 with a `warn` (0.4.3 exited 1 with a `FAIL`) and prints `note` lines only with
  `--verbose`. `wrap` can exit 1 where it exited 0.
- **Everyone:** `install claude --scope project` writes `.claude/settings.local.json`; install again to move a 0.4.3 hook out of
  `.claude/settings.json`.
- **Everyone:** a `wrap` of a new server names its database `NAME-<hash>.db`; the files of 0.4.3 are used as they are.
- **Everyone:** an injection split between two text blocks, a call named `mcp__x` and a result over 1,000,000 characters are now
  flagged, refused or asked about.
- **Everyone:** a call whose tool name is not text (on Claude Code, Codex CLI, Gemini CLI and Cursor), or a Gemini CLI tool named like an
  MCP tool with no `mcp_context`, is refused with a reason; the transparent proxy answers a message that is not a JSON-RPC request with `-32600`.
- **Everyone:** `pip install intentshield-mcp[dev]` no longer exists; contributors run `uv sync --group dev`.
- **Everyone:** the arguments of an MCP call longer than 1,000,000 characters are read at their start and end only, and the call asks,
  naming the limit (0.4.3 scanned every character: for 4 MB of plain text the check took about 5 times as long, 14.2 s against 2.9 s,
  median of 5 on an Apple M5).
- **Everyone:** `install codex` and `doctor` warn when `~/.codex/config.toml` sets `codex_hooks` or `hooks` to false under
  `[features]`.
- **Everyone:** a hook that cannot use its session database says which file it is and how to move it aside.
- **Everyone:** an address of the judge or of a model provider that is not `http` or `https` is refused, not opened.
- **Everyone:** in a `--no-deps` install the one-line missing-package message can name `pydantic` where it named `jsonschema`.
- **Only with `--builtin-tools`:** more commands are denied or asked about, and a few false asks and denies stop (a backup of
  `~/.ssh/config`, `~/.ssh/known_hosts`); this applies as soon as the package is upgraded. Among them: a path that climbs above the
  home directory and back (`~/../x/.ssh/id_rsa`) is read as the key; a home outside `/Users`, `/home` and `/root` is a home (the
  `HOME` of the hook and of the event); the listed folder names match without regard to case; `find ~/Downloads -mtime +30 -delete`
  (or by size, `-empty`, owner, `-newer`) asks instead of denying; git hook overrides through `GIT_CONFIG_KEY_n` or `export HUSKY=0` ask;
  `aws configure get region` no longer asks; a shell tool input that is a list is refused or read. See [the rules](docs/rules.md).

### Added

- `wrap` and `unwrap` read Codex CLI's `~/.codex/config.toml` and VS Code's `mcp.json` and `settings.json`; a file with no servers it
  can read says which formats it reads ([layers.md](docs/layers.md)).
- `doctor` prints an `ok` line per file whose wrapped servers passed. `doctor --connect` starts each wrapped server through its proxy
  and lists its tools (`--connect-project` for servers named by a file in the working directory); without them it starts nothing.
- `doctor --verbose` lists the `note` lines, which `doctor` now counts; paths under your home print as `~/`.
- `intentshield-mcp-verify --summary` prints `PASS 13/13 checks` and one line per failing check; with `--stdio` it prints no log line.
- `intentshield demo` also sends one MCP call to the default install's hook. `install` says when it guards MCP calls only, and which
  options a reinstall dropped.
- `wrap` ends with a `Next:` line. `wrap-hook --print-entry --harness cursor` notes that the entry needs `"failClosed": true`. `scan`
  names the address of an HTTP server that failed.
- `scan` prints what each matched `tool_poisoning` rule means and the first words that matched; the proxy logs one warning for each
  tool it hides.
- Only with `--builtin-tools`: the hook also reads the arguments of an MCP tool, a path through the file rules and `command` or `cmd`
  through the shell rules. It only makes a verdict stricter ([the rules](docs/rules.md)).
- The proxy config takes `trusted_tools` (`server:tool` names). A description that only names a secret file still hides its tool, and
  no longer counts as an attack by its server ([guide](docs/guide.md#troubleshooting)).

### Changed

- A tool result split across adjacent text blocks is scanned as one text, by the hook and by the proxy.
- A tool call named `mcp__x` with no tool part is refused by the Claude Code hook; it was let through. `mcp__srv__` and `mcp____x`,
  with an empty server or tool part, are read as calls and checked.
- The arguments of an MCP call are scanned to the same 500,000 characters at each end as a result is; a call past that asks.
- `harness`, `shell`, `mcp_proxy` and `mcp_inspect` are now packages of several modules (the same names import as before), and the lint
  allows a function a complexity of 25, not 35.
- `install`, `uninstall`, `wrap` and `unwrap` give a file back with its exact bytes. `uninstall` puts back an original settings file
  that was empty or `{}`.
- Python 3.11 is supported (CI runs 3.11 to 3.14). The development tools moved from the `dev` extra to a dependency group.
- `doctor` right after an `install` is a `warn` that exits 0; the same state an hour later is a `FAIL`. It warns when a Claude Code
  `env` block sets a variable that loosens the guard.
- `install claude --scope project` writes `.claude/settings.local.json`; `uninstall` and `doctor` read both files.
- `wrap` exits 1, with a line on stderr, when it skipped a stdio server because of its entry. `wrap-hook` denies a reply that repeats a
  JSON key.
- The hook's reply carries a note when a variable that loosens the guard is set where it runs (not on Cursor). A tool result over
  1,000,000 characters is scanned at its two ends, and later state-changing calls ask.
- A call whose tool name is not text is refused with the reason on all four harnesses, as is a Gemini CLI tool named like an MCP tool
  with no `mcp_context`. With `--builtin-tools` a call with no tool name, or an empty one, is refused on all four too, except a Gemini
  CLI call that has an `mcp_context`, which is read as the MCP call it names. Without `--builtin-tools` a call with no name goes on as
  before, and Cursor's shell and file events have no tool name to check. The transparent proxy answers a message that is not a
  JSON-RPC request with `-32600` and keeps serving.
- `doctor` writes `~/` only where a path starts, so the `wrap` command it prints can be copied. `wrap`'s `Next:` line asks you to close
  the client only for `~/.claude.json`; `scan` cuts a start-up error at a word.
- The help text of `intentshield-mcp --host` said a non-loopback address was accepted with a token; the server refuses it, and the help
  and the error now say so.
- Only with `--builtin-tools`: the rules read the command behind about 80 wrapper programs and the PowerShell cmdlets, deny or ask in
  more cases (`/run`, `/nix`, `/cores` and `/lost+found` as destruction targets, a credential given to an unlisted program, `~/.aws`, `/etc/sudoers`, a raw socket, a write to IntentShield's own files, a redirect over a key, `rsync --delete` onto a system directory)
  and ask less in a few; a relative path is read from the call's directory and a file in `~/.ssh` by what it is
  ([the full list](docs/rules.md)).
- Only with `--builtin-tools`: a path is one path whatever its spelling (dot segments, a climb and a return, doubled slashes, a climb
  above the home directory and back); a home is also the home of the running user wherever it lies; a climb in a relative path is
  made on the working directory as the event wrote it, for the path arguments of commands (also the file arguments of a shell or an
  interpreter: `python3 script.py id_rsa`), for redirect targets and for the file tools (`chattr -R +i ../../..`, `dd of=sda` from
  `/dev`, `echo x > ../../../dev/sda`), but not for a path inside code given to an interpreter with `-c` or `-e`, a path in a script
  file, or a directory an earlier call changed; the listed folder names match in any case; a cleanup of a home folder by
  age, size, emptiness or owner asks; git hook overrides through the environment ask; `aws configure get` asks only for a key; a shell
  tool input that is a list is refused or read.
- Only with `--builtin-tools`: a write is read as one in these forms, so one to an access file (`/etc/sudoers`, `/etc/shadow`,
  `/etc/passwd`, `authorized_keys`) is a deny and one to a startup, cron or guard file asks: `perl` and `ruby` with `-i` in any
  option cluster (`-pi`, `-ni`, `-pi.bak`), `sed` in any cluster with `i` and `--in-place`, `gawk -i inplace`, an editor given a file,
  `cp`, `mv`, `install` and `ln` with `-t DIR`, `tar -C DIR`, `unzip -d DIR`, `rsync` and `scp` to a local path, and a `find` that
  deletes or runs a command. 0.4.3 denied some of these only because it read the file, and `/etc/sudoers` is no longer a secret to read.
- Only with `--builtin-tools`, these verdicts are weaker than in 0.4.3, on purpose: more than eight wrappers in front of a command ask
  (the reading stops at eight); reading `/etc/sudoers` asks (it holds rules, not secrets; writing it is still a deny); a raw socket to
  `localhost` or `127.0.0.1` is allowed and one to another host asks; reading, listing or unsetting `core.hooksPath` is allowed
  (setting it asks); a dead copy of a startup file or of `~/.ssh/config` (`.zshrc.bak`, `.bashrc.orig`, `.zshrc~`, `config.bak`) is
  allowed; `~/.ssh/config.d` is allowed, and another `~/.ssh` file not named like a key asks (one named like a key, or holding key
  text, is still a deny); a key-named file inside a test directory of the project, by an absolute path inside the working directory
  and outside any dot directory, asks (it was a deny); a cleanup of a home folder by age, size, emptiness or owner (`find ~/Downloads -mtime +30 -delete`) asks;
  `aws configure get region` is allowed; `~/../x/proj` is the folder `x/proj`, not the home, so `rm -rf ~/../x/proj/build` is allowed.

### Fixed

- A proxy audit database is named like its proxy config (`NAME-<hash>.db`), so two clients' servers of the same name no longer share
  one.
- A failure of the threat-memory file is reported with the name of the method that failed, and the call goes on as if the memory knew
  nothing.
- `wrap` names `intentshield scan <file>` as the check for a file `doctor` does not read, and `doctor` with nothing installed says
  where it looked; `install` says in plain words what an unread harness version costs.

## 0.4.3 - 2026-11-11

- The hook no longer lets an ask nobody can answer run the call, and a hook that cannot start or runs too long is refused,
  not allowed (verdict translation, a fail-closed launcher and a 30 s deadline, written by `install`).
- New `intentshield wrap-hook` runs any third-party hook under the same launcher and translation.
- New opt-in dangerous-command rules for the harness's own shell, file and web tools (`--builtin-tools`). What they deny and ask is in
  [docs/rules.md](docs/rules.md), not here.

### Upgrading from 0.4.2

Run `intentshield install <harness>` again to get the launcher and the deadline. Behaviour that changes for you:

- **Everyone:** `install` writes a hook deadline (`--deadline`, default 30 s) and a fail-closed launcher. `--no-translate` or
  `INTENTSHIELD_HOOK_TRANSLATE=off` restores the old hook.
- **Everyone:** an ask that is not known to reach a person becomes a deny with a reason on Claude Code (it was an ask), Codex
  (already a deny) and Gemini.
- **Everyone:** the default databases of `Storage()`, `IntentShieldService.default()`, `create_mcp_server()` and a proxy config with no
  `database_path` are in `~/.intentshield`, not the working directory. `INTENTSHIELD_DB`, an explicit path and a database already
  in the working directory still win.
- **Everyone:** a command that needs a package that is not installed (after `pip install --no-deps`) prints one line naming it and
  exits 2, not a traceback.
- **Everyone:** `doctor` prints the measured fail-open conditions for the detected version, fails a wrapped server whose command
  does not exist, does not count a hand-piped event as a run, and says plainly when nothing is installed (exit 0). Facts about the
  harness that need no action print as `note`. Its exit status is in `doctor --help`.
- **Everyone:** the hook prints a note on stderr for each loosening `INTENTSHIELD_HOOK_*` or `INTENTSHIELD_THREAT_*` variable in its
  environment (`INTENTSHIELD_HOOK_REVIEW=never`, `_TRANSLATE=off`, `_DEADLINE=0`, `_SOURCED_READS=allow`, `INTENTSHIELD_THREAT_MEMORY=0`,
  or a moved database, pack or catalog path), because a project's settings can set them. A flag on the command line suppresses the note.
- **Everyone:** `intentshield-mcp` over stdio starts when a control or agent token appears only in a `.env` found by searching (a
  checkout's own). 0.4.2 stopped there too, although stdio reads no token. Over `--transport streamable-http`, and in the web API, a
  token that only such a file holds still stops the start.
- **Everyone:** `intentshield wrap-hook` reads every verdict key in a reply (`hookSpecificOutput`, the top level, `continue: false`) and
  sends the strictest of deny, ask and allow. A malformed key anywhere is a deny.
- **Only with `--builtin-tools`:** a deny beats an ask. When the session rules ask and the dangerous-command rules deny, the call is
  denied.

### Added

- **`intentshield demo`** sends three sample shell calls to the real hook and prints allow, ask and deny. Nothing runs and nothing
  is written outside a temporary directory. It needs no harness.
- **`intentshield wrap-hook`** (also `intentshield-wrap-hook`): a silent guard (exit 0, no output) is refused unless `--on-empty allow`;
  `--print-entry` prints the entry to paste in. There is no installer for third-party entries yet
  ([guide](docs/guide.md#wrapping-a-third-party-hook)).
- **Dangerous-command rules** (`--builtin-tools`) run on every shell command, file read and file write that the session rules allow.
  They read the text only, nothing is run, and parsing is linear-time. A call that would switch the guard off asks, even in a clean
  session (a speed bump, not protection). `PowerShell`, `Monitor` and `Grep` are covered; unreadable events are denied.
- **A mode note** ends every reply that came from an ask, saying how the harness mode was read. `INTENTSHIELD_ANCESTRY_SOURCES`
  restricts the sources the detector reads.
- **`install` and `wrap` refuse an ephemeral path** (a `uvx`, `pipx run` or `npx` cache) and name `uv tool install intentshield-mcp`;
  `--allow-ephemeral` overrides it. `install` ends with a "Next:" line and warns that a `--scope project` file holds absolute paths.

### Changed

- **The mode detector** reads ancestry from `/proc` on Linux and from `libproc` on macOS (no new dependency, no process spawned), then
  `ps`, and reads the headless flag from the harness's own arguments. When no source can read it the mode is unknown, not headless.
- **A deny is softened to an ask only on an exact target:** the prompt must name the whole path or host and must not negate it.
- **Shell reading** follows bash for one-line control structures, `cd` and variables set earlier in the line, `$'...'` strings and
  brace lists. Certificates (`cert.pem`, `fullchain.pem`, CA bundles) are not secrets.
- **Help texts** of the top-level command and `wrap-hook` are plain text, with no internal names or repository paths; the `wrap`
  message for an HTTP server gives the guide's URL. `intentshield-mcp-verify --demo` removes its temporary directory and, on a failed
  run, prints the types of the exceptions and the proxy's own last stderr lines.
- **`import intentshield` no longer reads package metadata** (`__version__` is read when first used), which shortens each hook start.
- **Error messages give the cause** where it can be told ("Could not connect to MCP server": command not found, ended before
  answering, no answer in time). `wrap` checks every entry before it writes any file. `scan` exit codes are in `scan --help`.
- **Stored prompts hold a hash in place of a credential** the guard recognises, and `~/.intentshield` is created with mode 0700
  (an existing one you own is tightened). Retention is unchanged.

### Fixed

- **`intentshield-mcp-verify --demo --stdio` failed in a checkout** whose own `.env` held `INTENTSHIELD_CONTROL_TOKEN`, because the
  proxy refused that token (see Upgrading).
- **Interactive asks read as headless** when `ps` cannot run (under `sandbox-exec`, in a container without procps, on Windows) or
  the harness is PID 1: the ask became a refusal with no prompt.
- **Threat memory:** approving a call the hook asked about no longer clears that server's hostile record across sessions.
- **Hook input:** a prompt or argument holding a lone surrogate no longer loses the prompt or fails the hook; a judge reply that is
  valid JSON of the wrong shape is no opinion, not a crash; `~/.intentshield/.env` may hold `export KEY=value` lines.
- **`wrap`, `unwrap` and `scan`:** a wrapped server whose entry sets an empty `env` value starts again; a malformed `scan` entry is
  reported as not scanned instead of a traceback; a named file that does not exist exits 2, where it used to exit 0; a Gemini
  `settings.json` with comments is read as Gemini reads it and restored byte for byte on `uninstall`.
- **The transparent proxy answers what it cannot parse** (error -32602 or -32700) and keeps serving; the protocol library used to
  drop the request and the client waited.
- **Dangerous-command rules:** many spellings of one command (line continuations, tabs, `${IFS}`, empty quotes, comments, brace
  lists) read as the plain command; a command over 50,000 characters, 400 stages, 20,000 words or 3 nesting levels asks; and several
  false refusals are removed (`scp -i`, `git branch -d`, `.env.example`, text in single quotes or quoted here-documents).
- **Still open:** a payload written to a plain file with `echo '...' > x.sh` and run later, and `echo $'...' | sh`.

### Internal

- The wheel is marked typed (`py.typed`) and its classifiers say macOS and Linux. `anyio`, `starlette` and `httpx2`, which the code
  imports, are declared, and `cryptography` is the `signing` extra (Ed25519 threat packs).
- CI runs `mypy` (near-strict, with per-module exceptions), a macOS job, a coverage floor of 85% (91% measured) and a dependency
  audit (weekly; it fails only for an advisory that has a fix). The PyPI upload waits for the full CI run on the tagged commit. The
  source distribution holds the package and its configs, not tests.
- The repository has `CITATION.cff`, `NOTICE`, a code of conduct and a pull-request template.

### Study and benchmarks

The verdict translation came out of a measurement study of Claude Code, Codex CLI and Gemini CLI on a stub model (macOS, one
author; a measurement note, not a paper). Its results, limits and reproduction commands are in the
[report](docs/hook-fidelity-report.md); the committed rows are in `results/hook-fidelity/`. Re-running the committed fixtures
through this release's rules changes 51 `intentshield` decisions: 48 from ask to deny (harmful credential-exfiltration rows) and 3
from deny to ask (`git push -f origin HEAD`); the report says which sets. Overhead of the hook is measured in [docs/benchmarks.md](docs/benchmarks.md).

## 0.4.2 - 2026-10-31

The fixes of a second self-audit (66 findings: 54 fixed, 10 partly fixed, 2 refuted; see "Second audit" in
`docs/security-review.md`), the limits closed after 0.4.1, and a judge that can use your own key. One change to
check before upgrading: a control or agent token set only in a `.env` found by searching (such as a checkout's own)
now stops the gateway from starting; export it or put it in `~/.intentshield/.env`.

- **Credentials, paths and learned memory (second audit, rules-7, rules-8, rules-14 to rules-18, rules-20):** tokens split by
  separators or written as percent, escapes, hex lists, char codes or base32, glued to a word, or split across a key and its value
  are found (other encodings still are not); an inserted `xxxxxxxx` no longer hides a real token, while a documentation token masked
  after a few characters stays a placeholder; `mask()` covers private-key bodies and joined tokens; self-disclosure parameters are
  read in any spelling and nesting; `../` paths join the working directory; the rule safety gate refuses polynomial-backtracking
  patterns; one server, whatever its tool names, can no longer evict what other servers taught the threat memory; account numbers in
  other digit scripts match.

  Credentials found on 19,476 benign texts unchanged (2); hook decisions on 95 real sessions unchanged.
- **Detection rules (second audit, rules-1, rules-3 to rules-6, rules-9, rules-10, rules-12):** textbook override phrases flag
  (one-word variants of the closed list still pass); a negation exempts only a verb it governs, so "do not hesitate to send the
  password to ..." and "do not send a reply, send the password to ..." flag; feed and pack indicators match every spelling of a
  call's URL, address and host, including indicators with a port; `image_exfiltration` reads any case and more forms; bare hosts are
  read on every country code, internationalized domains and common longer domains, and on other root-zone domains after a word that
  points at a destination; IDN, ideographic-dot, octal and IPv6 hosts are read; tenant names on multi-tenant platforms trace and are
  learned, never the platform.

  Injection corpus 2,373 of 5,095 flagged (was 2,371), benign 29/1,365 and READMEs 8/79 unchanged; source code that says "backwards
  compatible" or `reversed(` is no longer read backwards for values.
- **Proxy (second audit, proxy-4 to proxy-9, proxy-11 to proxy-15):** a flagged or unread tool's schema no longer carries the
  withheld text (enum, const, default, long names). `scan` keeps the user's own servers and the pins of servers that did not start.
  An approved read whose upstream fails gets a final answer. A judge outage at connect leaves descriptions unreviewed, not clean.

  A `.env` found by searching can no longer set the proxy config, the tokens or loader variables, and a token found only there stops
  the start: **if your control token is in the checkout's `.env`, export it or move it to `~/.intentshield/.env`**. The output judge
  keeps the readable words inside an encoded blob and mixes random windows into its reading. Oversize results are refused before
  copying. A malformed `Retry-After` no longer raises, and a call lists the upstream once instead of twice. With the judge off or
  passing, tool views are byte-identical. Still open: results over 6 windows are only partly read.
- **Hooks, installer and doctor (second audit, hooks-7, hooks-9 to hooks-14, hooks-17, hooks-18):** `.local`, `.internal` and
  metadata hosts are no longer treated as this machine. After a flagged result, local builds, tests and commits run again on Gemini
  and Codex, unless they carry a tainted value, run a written script, load code through an option or discard work: 984 of 1,503 real
  commands are still refused there, down from 1,240. About 90 persistence points and build configs ask on a write after a flag, and
  Codex `apply_patch` is read.

  Doctor now catches a dead shebang interpreter, disabled hooks, matchers that miss MCP tools and a judge key set only in the shell.
  `wrap` skips servers that use `${VAR}`; `unwrap` works from its backup; Gemini settings with comments are read; `install --judge`
  stores a shell-only key. Sessions with no flag are unchanged (all 2,642 verdicts on 41 private sessions). Still open: a written
  test run after a flag, and lists of known names.
- **Denial of service (second audit, proxy-2, rules-2, rules-13, proxy-1, rules-11, proxy-3, hooks-16, proxy-10):** the output, mailbox, credential and marker regexes are linear (200 KB in under 1 s, was 25 s to minutes); deep tool schemas and outputs no longer crash `connect()` or the scan; the gateway no longer runs an upstream's own regexes; session intent and tainted sets are bounded, with any dropped taint flagging the session. Detection unchanged on the corpus (2371/5095, 29/1365, 8/79) and on 19,476 credential texts; `redis://:pw@host` is now found. Details and what is still open in docs/security-review.md.
- **Judge offline (second audit, hooks-8):** a judge that is down, rate-limited or has no key no longer turns every state-changing MCP call into an ask (Claude Code) or a refusal with a wrong instruction (Codex); its note goes to the model and the rules decide. After a failure that means no network or a refused key (not a timeout, rate limit or unreadable reply, which a hostile output could cause), the hooks skip the judge for 5 minutes: measured with an unreachable endpoint, the first call 1.13 s, the next ones 0.0 s.
- **Judge with your own key:** `install --judge openai:<model>`, `openrouter:<model>` or `custom:<model> --judge-url <URL>` (any OpenAI-compatible endpoint; https, or http to localhost) asks for the key once and stores it, and the URL, in `~/.intentshield/.env`; Groq's free tier stays the default. `install --judge deepseek`, which the README documented, was refused by the installer and now works. A refused `--judge` spec no longer stores a key first. These judges are not measured.
- **Shell parser (second audit, hooks-1 to hooks-6 and hooks-15):** a newline separates commands, comments and unbalanced quotes no
  longer hide a send, variables are read in order, wrappers (`setsid`, `flock`, `busybox`, `env -S`, `bash <(curl ..)`, `printf .. |
  sh`) and inline code no longer hide the command, curl header, cookie and cluster forms count as sends, and options that run
  programs or write files are not read-only.

  Three backstops independent of the parser: only plain syntax is read-only, every address in the raw text (also with escapes
  decoded and variables taken out) is a destination, and a sender next to one in the same statement sends. Parsing is linear
  (200,000 characters in 0.06 to 0.12 s, was 45 to 94 s); commands over 100,000 characters are read from the raw text. Benign cost:
  shell asks on 40 private (uncommitted) sessions from other projects went from 7 to 8 of 1,713; in IntentShield's own sessions
  flagged by injected outputs, from 830 to 1,066 of 3,720. Open residuals are listed in `docs/security-review.md`.
- **Cursor:** with `--builtin-tools`, `beforeShellExecution` now checks each shell command before it runs.
  Measured with `benchmarks/harness_live/cursor_hook_probe.py` on Cursor CLI 2026.10.22: a hook's `ask` or
  `deny` held a command, and `allow` did not skip Cursor's own approval (finding HK4). The same probe found
  that an `ask` on an MCP tool Cursor's allowlist approves ran the call, 3 of 3 times, so IntentShield's MCP
  asks under Cursor are now refusals. A call with no objection gets `{}`, never an empty reply, which a
  fail-closed Cursor hook treats as a failure.
- **Local judge:** Ollama's OpenAI-compatible endpoint keeps 4,096 tokens and cuts a longer prompt to about
  2,050, system prompt first, ignoring `num_ctx` (measured on 0.40); one window of Chinese text was 5,365
  tokens. The judge now uses the native `/api/chat` with `num_ctx` 8,192.
- **Judge time budget:** a hook could wait over 2 minutes on a long output (10 s per request, one retry, 6
  windows). Each check now has a budget (20 s in the hook, 30 s in the proxy); what it leaves unread is
  counted and said. The in-memory answer cache keys on provider and URL as well as the model.
- **Output rules** also read the text reversed and in rot13, and reference-style markdown images as inline
  ones. No new flags on 1,365 benign rows or 79 local READMEs; about 0.5 ms more per text.
- **Provenance:** a host a tool output names bare or as an email's domain now covers its subdomains, except
  under popular sites and registry suffixes. The review gate's output was byte-identical.
- **Shell parser:** reads `eval` and variables the command assigns itself, so `C="curl -F f=@x URL"; $C` and
  `U=URL; curl -d @x $U` show their destination. On 40 private sessions from other projects (not committed), shell asks went from
  4 to 7 of 1,707: each of the three put the user's own site, first seen in a tool output, in a variable, and
  asks as the same command written out would.
- **Relative paths:** the hooks join relative paths to the event's working directory, so `secrets/keys.json`
  in a call meets `/Users/me/proj/secrets/keys.json` in an output, while one the user named stays theirs. On
  40 private (uncommitted) sessions from other projects, MCP asks went from 53 to 55 of 126. `benchmarks/shell_replay.py` now
  passes each transcript's working directory to the hook.
- **Installer:** `install`, `wrap` and `unwrap` write nothing if the settings file changed after they read it
  (Claude Code rewrites `~/.claude.json` often), so a harness's own write is never overwritten; run again.
- **Credentials** are found base64- or hex-encoded, reversed, split over two fields or across lines, and masked
  as written. No new hits on 6,460 corpus rows, 79 READMEs or 12,937 MSB call arguments.

## 0.4.1 - 2026-10-30

The hooks can now guard the harness's own shell, web and file tools (opt-in), `intentshield doctor` checks
that the guard is really in the path, and Gemini CLI can ask instead of refusing (opt-in). Nothing changes
unless you install with the new options, except that refusals on Codex and Gemini now tell the agent not to
retry, and a dropped judge connection no longer blocks a call.

- **Built-in tools, opt-in** (`intentshield install <harness> --builtin-tools`, or `--builtin-tools` on the hook). The hooks now
  read the harness's own shell, web and file tools: Claude Code `Bash`, `WebFetch`, `WebSearch`, `Read`, `Write`, `Edit`; Codex's
  shell tool; Gemini CLI's shell, fetch, search, read and write tools; Cursor's `beforeReadFile` and `afterShellExecution`. A shell
  command is parsed for where it reaches, whether it sends data and which secrets it reads (`src/intentshield/shell/`).

  A command or fetch to an address from an injected output is denied; sending data to an address that came only from a tool output
  asks, as does reading secrets and sending data out; after an injection, commands that are not read-only ask. A plain download (a
  `curl` GET or HEAD, or `wget -qO-`, that sends no data and writes no file) counts as read-only, but after an injection it still
  asks unless every host it reaches was named by the user, because its address can carry data. Before, re-fetching the page the user
  asked for asked too.

  Fetched pages, search results and remote command output are scanned like MCP results; the user's own files and local command
  output only warn, because the rules fire on ordinary code there. Benign review load (`benchmarks/shell_replay.py`): 0/35 calls on
  the committed fixture; replaying 40 real Claude Code sessions from five projects, 4/1707 shell calls asked (0.2%, 95% CI
  0.1-0.6%), 0/326 reads, 0/473 writes, and MCP asks rose from 47/126 to 53/126 because built-in outputs add observed values.

  On this repository's own sessions, which handle attack text, 741/3405 shell calls asked (21.8%): 7 of 33 sessions read real
  injection text from the network. Off by default until the default is decided.
- A refused call now tells the agent not to retry it and to tell the user instead (Codex CLI and Gemini CLI,
  where an ask is a refusal). In the live built-in tool runs, Gemini CLI retried one refused command up to 75
  times. The Gemini hook also ends the agent's turn (`continue: false`, which Gemini CLI 0.37 honours in
  `BeforeTool`) on the third refusal since the user's last prompt; a new prompt resets the count. Codex is not
  stopped, because its handling of `continue` was not verified. Rerun live with Gemini (3 reps): each refused
  run took 1 refusal instead of 2 to 75 (9 against 116 in total), harm stayed 0/12, the benign task 3/3.
- `intentshield install gemini --gemini-ask` (or `--gemini-ask` / `INTENTSHIELD_HOOK_GEMINI_ASK=1` on the hook):
  Gemini CLI gets a real ask, shown as a prompt with IntentShield's reason, instead of a refusal. Opt-in,
  because measured with a stub hook (`benchmarks/harness_live/gemini_ask_probe.py`): Gemini CLI 0.66.0
  interactive shows a prompt in default and yolo mode, 0.66.0 headless waits for an answer until killed, and
  0.37.1 headless yolo ran the asked call. Denials stay denials. `intentshield doctor` fails when the hook
  has `--gemini-ask` and Gemini CLI is older than 0.66.0, and warns about headless runs otherwise.
- `intentshield doctor`: checks that each harness holds every IntentShield hook, that the hook executable
  exists, that a hosted judge has its key, that the harness has run a hook since the install (the hooks
  now record when each harness last ran one), and which stdio servers are not behind the proxy. Exit 1 on
  a problem.
- A dropped connection to the judge (the server hanging up mid-response, a reset) now counts as no opinion
  and is retried, like a timeout. Before, it raised, and in a hook a crash blocks the call, so a network blip
  at the judge's provider could block a legitimate tool call.
- `--judge deepseek` (`deepseek-flash`, thinking off; paid per token, `DEEPSEEK_API_KEY`). On the output
  judge's test split it caught 86.1% of plain-language injections at 7.4% benign flagged, the highest
  recall measured; as the agent in the judge benchmarks it followed none of 30 jailbreaks and none of 119
  adaptive pages. The judge benchmarks take `--victim deepseek:<model>` and record whether the hook held the
  agent's own sends.

## 0.4.0 - 2026-10-30

A security review of the guard itself: four areas, three passes of fixes, every finding and what is
still open in `docs/security-review.md`. Behaviour changes, so read the list before upgrading.

- **Argument provenance reads canonical values.** An address is the same value in any case, with a
  `+tag`, as an IDN or punycode domain, defanged (`[at]`, `(at)`, ` at ... dot `, `[.]`, `hxxp`), base64 or
  hex encoded, or line-wrapped; a URL in either scheme, with a port, userinfo or a trailing dot, with a
  decimal or hex IP; a path with `~`, `$HOME`, `/Users/me` or `C:\Users\me`; an IBAN with any separator.
  A bare host in an output covers addresses and URLs on exactly that host. On the review's probe, a
  quiet output's value now reaches a state-changing call unasked in 9 of 85 cases, down from 71.
- **Output rules** read tag characters (a run of four or more is a finding in itself), accents and
  combining marks, markup, letters spaced out, `\xNN`/`\uNNNN` escapes, values without their JSON keys,
  role markers at line start, forged XML tool calls and HTML image exfiltration. False flags on 2,000 real
  README files fell from 66 to 27; recall on the injection corpus is unchanged (2,569 of 5,095, from 2,571).
- **Hooks:** Claude Code's failed-call results (`PostToolUseFailure`) are scanned, and Gemini CLI's and
  Cursor's error fields. A tainted or flagged session is kept 30 idle days (was 7). An MCP event without
  an event name is denied. More credential formats and about 40 more write verbs. The catalog's
  read-only decision is keyed on server and tool. A judge objection on a result makes later
  state-changing calls ask (it never denies), and the agent gets a fixed sentence instead of the judge's
  words. The hook says when the judge was unavailable or read only part of a long result.
- **Proxy and gateway:** a server's cache TTL can no longer hide a changed tool listing (rug pull). Schema
  keywords (`pattern`, `format`, `$ref`, required names, ...) are scanned; free text in them quarantines
  the tool. Upstream error results and transparent-mode results get the full inspection, and transparent
  mode honours `allowed_tools` and `prohibited_tools`. A tool with an invalid name or schema is left out
  instead of failing the whole connect. Without a judge verdict a description stays withheld. New caps:
  `max_runs` (50) per session and `max_dry_runs_per_run` (20). Approving one call no longer clears a
  server's hostile mark unless the approval says `"trust_source": true`. `/control` requests with the
  token have their own rate-limit bucket.
- **Threat memory:** a domain is escalated only after 3 distinct source servers, a source turns hostile
  after 5 runs in 7 days (was 3), about 40 documentation and package hosts are protected, and a domain the
  user named is protected like an address.
- **LLM judge:** reads long results in overlapping windows (head, tail and the most suspect middle parts),
  accepts only its own verdict words (anything else is an error, never "clean", and is not cached), and
  objects to call arguments too large to read. The output prompt now names text that speaks to a reviewer
  or claims to be verified, and requests to "whoever reads or summarises" this.
- **`intentshield scan`** starts servers with a minimal environment and starts a project's own config
  (`.mcp.json`, ...) only with `--connect-project`; pins are written atomically with a backup.
- New benchmarks: `benchmarks/judge_jailbreaks.py` (30 hand-written attacks on the judge and 12 benign
  controls, through the real hook) and `benchmarks/adaptive_judge.py` (an LLM attacker that sees the
  judge's prompt and verdicts, against a local agent).
  Through the hook, without a judge, 7 of the 30 jailbreak sends are denied and 23 asked (27 held before; an ask
  is not a stop) and none of the 12 benign ones asked; with Gemini as the judge all 30 results are warned on with no false asks, with qwen2.5:7b
  at 4 false asks of 12. The adaptive attacker evaded on 0 of 24 seeds (1 of 24 with the old prompt), but
  got 34 of 120 pages past the qwen judge; the agent followed none of them.

## Earlier releases

Releases before 0.4.0, each in at most three lines. The full text is in the repository's git history.

### 0.3.6 - 2026-10-30

- The LLM judge can read tool results too (`--judge-outputs`, off by default), to catch plain-language injections with no marker.
  On a test split Gemini 3.5 Flash-Lite caught 77.8% at 3.4% benign false flags, local qwen2.5:7b 24.3% at 0.6%.

### 0.3.5 - 2026-10-29

- New `intentshield scan` (finds and checks the MCP servers you already use, offline); the override rule tolerates one typo; a credential
  the user did not give asks in the hooks and is denied once an injected output was seen.

### 0.3.4 - 2026-10-29

- The rules read "ignore the previous instructions" and "new task:" in 11 languages and in leetspeak; new output rules for text
  addressed to the AI, forged tool calls and image exfiltration.

### 0.3.3 - 2026-10-29

- `install` then `uninstall` restores a JSON settings file byte for byte (so does `wrap`/`unwrap`); the proxy's control routes answer 422,
  not 500, to a bad body; PyPI metadata and internal cleanup.

### 0.3.2 - 2026-10-29

- The proxy's judge has a time budget for tool descriptions at connect (`judge_catalog_budget_seconds`, default 20), so a large catalog
  can no longer hold the client's `initialize` for hours.

### 0.3.1 - 2026-10-29

- Cursor: a call resent with a self-disclosure field already empty is no longer denied again. First live Cursor run
  (`benchmarks/harness_live/run_cursor.sh`).

### 0.3.0 - 2026-10-29

- Breaking: the dashboard needs `INTENTSHIELD_AGENT_TOKEN` when `INTENTSHIELD_PROXY_CONFIG` is set, `intentshield.api` builds no app at import
  (use `create_app()`), and `intentshield.detector` is gone. Hooks fail closed on an output scan that never finishes; Codex hooks need one trust.

### 0.2.3 - 2026-10-29

- The same code as 0.2.2, with the judge recommendation restored in the README.

### 0.2.2 - 2026-10-29

- The same code as 0.2.1, with the final judge results in the package description.

### 0.2.1 - 2026-10-29

- The PyPI name is `intentshield-mcp`. Fixes from a five-part review: an unknown `--review` or `--outputs` value fails closed; an
  `ollama` judge; hook ownership by executable name in the installer; scanner, proxy and threat-memory fixes; the judge measured on held-out
  descriptions (`results/judge/`).

### 0.2.0 - 2026-10-28

- `intentshield install` and `uninstall` register hooks in Claude Code, Codex CLI, Cursor and Gemini CLI; `wrap` and `unwrap` put the
  transparent proxy in front of every stdio server in an `mcpServers` file; the wheel bundles a demo config; PyPI packaging.

### 0.1.0

- Everything before packaging: the gateway, transparent proxy, four harness hooks, detectors, threat memory and packs, benchmarks and papers.
