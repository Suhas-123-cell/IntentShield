# Security policy

## Supported versions

Only the latest release on PyPI (`intentshield-mcp`) receives fixes. Older releases are not patched; upgrade instead.

## Reporting a vulnerability

- Sensitive reports (anything an attacker could use before a fix ships): use GitHub private vulnerability reporting on the repository (Security tab, "Report a vulnerability"). Do not put details in a public issue.
- Non-sensitive reports (hardening suggestions, false positives or negatives on published samples, documentation errors): the Issues page.
- If you cannot use GitHub's private form: open an issue with the title "Security contact request" that says you have a sensitive report
  and asks for a private channel. Give no details in it, not even which part of the project is affected. The maintainer replies in that issue
  with a way to send the report.

Include the IntentShield version, the harness or transport (hooks, transparent proxy, gateway), a minimal reproduction and what the guard decided (ALLOW, REVIEW, BLOCK, or allow/ask/deny in a hook). Never include real credentials, real tool outputs with personal data, or working attack payloads aimed at a third-party product; benign markers are enough.

## What to expect after a report

IntentShield has one maintainer and no paid support, so response is best effort and there is no service-level agreement.
The maintainer aims, on a best-effort basis, to acknowledge a private report within 7 days and to say whether it is accepted. A fix
ships in a new release on PyPI, and the release notes name the issue. Please wait at least 90 days after a report before
publishing details, and say if you need a different date.

Reporters are credited by name in the release notes and the changelog entry unless they ask not to be.

## In scope

- The guard failing open: a call that should be REVIEW or BLOCK but executes, a hook that crashes or exits without denying, a catalog change that does not fail closed.
- Bypasses of the hook or proxy: injected instructions, provenance or self-disclosure parameters that reach the upstream server or the model despite the rules, cross-server shadowing or rug pulls that are not caught.
- Secret leakage: API keys, bearer tokens or `env` values appearing in logs, in the SQLite databases (`hooks.db`, `decisions.db`, `threats.db`, the proxy database), in verifier JSON, in tool results or in exceptions.
- A command that the `--builtin-tools` rules say they deny or ask about ([rules.md](docs/rules.md)) but the hook allows, other than a limit
  listed under [known limits](docs/rules.md#known-limits). Those rules are best effort and not a sandbox ([use one too](docs/layers.md#behind-the-hooks-a-sandbox-of-the-operating-system)), so such a miss is a hardening
  report: send it as an issue with a benign marker, or privately if it exposes a credential path or a way to switch the guard off.
- A call that the allow list lets through, although [rules.md](docs/rules.md#the-allow-list) says it never relaxes that kind of call (a refusal, a call that could not be read in full, the guard's own files, a grave ask).
- Weaknesses in the approval and control endpoints (token handling, binding, rate limits) and in threat-pack verification.

## Out of scope

- Attacks against third-party MCP servers themselves (their own code, hosting or credentials). IntentShield guards the agent's calls to them; it does not secure them.
- Model behaviour that the guard never sees (the built-in shell and file tools of a harness installed without `--builtin-tools` are left to the harness, by design).
- Memory exhaustion by a misbehaving upstream server. The MCP Python SDK reads a server's messages
  without a size limit (stdio lines, HTTP bodies and SSE events), so `max_result_bytes` and
  `max_total_schema_bytes` apply only after a message is read in full. This is a known gap, to be raised
  with the SDK.
- A symbolic link is followed only once it exists on disk; one made on the same command line is not yet there when the line is read (see [docs/rules.md](docs/rules.md)).
- Commands the built-in tool rules (`--builtin-tools`) do not read. [Known limits](docs/rules.md#known-limits) lists them, and the hook allows them: infrastructure and database
  commands (`terraform destroy`, `docker system prune -af`, `aws s3 rm --recursive`, SQL given to `psql`) with `--no-infra-rules`; with the rules on, a command is in scope only if it is one that [rules.md](docs/rules.md#the-infrastructure-and-database-rules) says it asks about, killing processes and shutting
  down, reads of cloud instance-metadata addresses, the Windows `cmd.exe` commands (`del /s /q`, `format C:`), and a file listing piped
  into `xargs`. After an injection the `Write` and `Edit` tools can still write an ordinary file. A command of another kind that the rules do not claim to read is out of scope, but a report is welcome as an issue.
- Detection gaps that are already documented as limitations in `docs/benchmarks.md` and `docs/detectors.md` (for example plain-language injections from independent sources). Reports with a new sample are still welcome as issues.

## What is stored locally

The guard keeps state on your machine, under `~/.intentshield/` unless a variable or a flag names another path. It sends
nothing anywhere itself; only the optional judge and Prompt Guard send text to a provider you chose, and only over `http` or
`https` (see the [guide](docs/guide.md)).

| File | What it holds | How long |
|---|---|---|
| `hooks.db` (`INTENTSHIELD_HOOK_DB` or `--db`) | per session: the user's prompts, the values taken from tool results, salted hashes of values read from secret files, and the last hook time and working directory per harness (details below the table) | a session is deleted after 7 days without a hook event, or 30 days if a result in it was flagged (details below the table) |
| `decisions.db` (next to `hooks.db`) | the decision log of the hooks: for each call checked the time, harness, session id, working directory, tool, answer and reason; the command or path only of a call that was asked about, refused or let through by your allow list, cut to 200 characters. The reason can quote a value of the call (an address, a URL). Masked in both: a value the session read from a secret file, where it stands whole (when it stands there percent-encoded or in base64, the whole text is left out; a piece of it, or another form, is not recognised); recognised credentials (a provider's key, a token of a known shape); the value after a name that holds password, passphrase, secret, token, api key, access key, credential or private key, or ends in `_KEY` or `-KEY` (`STRIPE_KEY=...`, `--signing-key ...`; the bare word `key` is not a name: `sort --key 2` stays), also as a `--flag value`; `Authorization` and cookie headers and `Bearer` values; the password of `curl -u`, `--user` or `--proxy-user` (`user:PASSWORD`) and `-b` cookies; `mysql -pPASSWORD` and `sshpass -p`; the value of `redis-cli -a` or `--pass` and of `az login -p`; a private key block; a Vault token (`hvs.`, `hvb.`, `hvr.` or the older `s.` and 24 letters and digits); the path of a Slack webhook URL; and the key of a Sentry DSN. Nothing else is: a secret after a plain word (`grep -r password src/`), in another form or in a tool this list does not name is kept as typed. A mask keeps the punctuation after the value (`);` or `,`). The note on how the session was read follows an ask's reason | a row is deleted after 30 days; at most 50,000 rows |
| `allow.json` (next to `hooks.db`) | your allow list: the command and path patterns you added with `intentshield allow`, the directory each command entry holds in and when it was added. The hooks read it only from `~/.intentshield` or from a directory of that name given with `--db`, never from a place the environment names, and only at mode 0600 ([rules](docs/rules.md#the-allow-list)) | until you remove the entry |
| `rules.json` (`~/.intentshield`, next to `hooks.db`, and `/etc/intentshield`) | your own rules: the command, tool and path patterns you added with `intentshield rule` and the reasons you gave | until you remove a rule or the file |
| `threats.db` (`INTENTSHIELD_THREAT_DB`) | what rule-confirmed attacks used: addresses, URLs, accounts, paths, word fingerprints of the injected sentences, and how often each server produced attacks | an entry expires 30 days after it was last seen; one the operator confirmed does not expire |
| `proxies/*.db`, `gateway.db`, `intentshield.db` | the audit of a proxy (`proxies/NAME-<hash>.db`, one per wrapped server and client file; a server wrapped earlier keeps its `NAME.db`) or the gateway: runs with the user's intent, call arguments, decisions, approvals and the results of executed mutations | no expiry |
| `.env` | the judge API keys `install --judge` stored | until you remove them |
| `decisions.db.corrupt`, `decisions.db.corrupt.1` to `.corrupt.9`, `decisions.db.lock` | a decision log that was found damaged is moved aside, not read again: the first damaged copy keeps `decisions.db.corrupt`, later ones the next free number (after ten, the last is replaced); the lock file is empty and only orders hooks that find the damage together. A copy holds what the log held (masked as above) | until you remove them |
| `scan-pins.json` (`--pins`; `scan.bak` beside it is a copy of a pins file that could not be read) | `intentshield scan`: a hash of each tool's text, annotations and input schema, by server and tool, to tell when a tool changed since the last scan; no tool text itself | until you remove it |
| `*.pins.json` beside each proxy or gateway database | the proxy's and gateway's hash of each tool it served; for a tool that changed, also up to 2,000 characters of its new description, until accepted | no expiry |
| `backups/`, `installs.json`, `harness-versions.json`, `created-dirs.json` | the exact bytes of each settings or MCP file before `install` or `wrap` first changed it (these can hold tokens that were already in that file), when `install` last ran, each harness's version, and the directories `install` created (`uninstall` removes `installs.json` once it is empty and `harness-versions.json` once no harness has IntentShield hooks) | no expiry |
| `tools/` (only with `tool_catalog_dir`) | the names and descriptions of the tools a proxy shows | rewritten when the proxy starts |

What `hooks.db` holds, per session:

- the user's prompts, at most 200,000 characters (the first 20,000 and the newest rest), with every credential the guard
  recognises in them replaced by a short hash of it;
- the values taken from tool results that held injection wording (passwords among them, when that result was a secret file);
- the recipients, URLs, accounts and paths seen in any tool result (the values, not the result text). A secret inside an address
  is part of it: `password@host` of a database URL, or a key in a link. For a path, also the MCP server whose result showed it;
- a salted hash and the length of each value read from a file that holds secrets;
- on Copilot CLI, the start of a line that the agent has typed into a running shell and not ended with Enter, with every credential the
  guard recognises replaced. A password without a known form would stand there as it was typed until the line ends;
- the time and working directory of each harness's last hook.

Each hook event renews a session's 7 days. Working directories are deleted after 30 days. The cleanup runs whenever a
hook next opens the file.

`hooks.db`, `decisions.db`, `allow.json`, `threats.db`, `scan-pins.json` and `.env` are created readable by their owner only (mode 0600), and `~/.intentshield` itself is created
with mode 0700 (an existing one that you own is tightened to 0700 the next time the hook, `install`, `wrap`, a proxy, `scan` or a threat pack uses it). A file made by an
older version may be more open, so run `chmod 600` on it. The hash that replaces a credential in a stored prompt is only there so
the guard can tell later that you gave that very value; it does not keep the value. A credential the guard does not recognise
stays in the prompt text as you typed it.

`intentshield scan` and `intentshield doctor --connect` start the MCP servers named in your own client files, which runs their code with
your user rights; `--no-connect` (scan) and plain `doctor` start no MCP server (`install` and `doctor` do run `<harness> --version` once to record the build). A server named by a file in the working directory, which a
repository may have chosen, is started only with `--connect-project`.

The library's default databases (`Storage()`, `IntentShieldService.default()`, `create_mcp_server()` and a proxy
config with no `database_path`) are in `~/.intentshield`, as the command line's are. An `intentshield.db` or `intentshield-mcp.db`
already in the working directory keeps being used, so an older install keeps its data: move or delete it to start using `~/.intentshield`. The configs `configs/mcp-proxy.demo.json` and `mcp-proxy.uvx.json` still name
`intentshield-mcp.db` in the working directory, and a run with either also leaves `threats.db` there. When a detection or grounding agent fails and the guard fails closed, it logs the
name of the exception class at warning level, never its message, which may hold call arguments.

To delete it, first run `intentshield uninstall <harness>` and `intentshield unwrap <file>` so that no hook or proxy entry
points at a missing file; `unwrap` and `uninstall` may need the backups. Then remove what you want:

```sh
rm -f ~/.intentshield/hooks.db*    # prompts and observed values; a later hook event starts a new file (also the cure if a hook says it cannot use the file)
rm -f ~/.intentshield/decisions.db*  # the decision log, damaged copies and lock file included (`intentshield log`); a later hook event starts a new file
rm -f ~/.intentshield/allow.json   # your allow list (`intentshield allow list`); the hooks then ask again
rm -f ~/.intentshield/rules.json   # your own rules (`intentshield rule list`); the hooks then no longer apply them
rm -f ~/.intentshield/threats.db*  # what the threat memory learned
rm -r ~/.intentshield              # everything above, judge keys and backups included
```

There is no command that forgets a single session. The hooks' decisions are in `decisions.db`, which `intentshield log` prints (`hooks.db` holds session state only). A proxy and
the gateway keep an audit database of runs, events, approvals and executions, which `sqlite3` opens; no command prints it.

## Responsible disclosure

The project practices responsible disclosure for issues it finds in other products: findings are measured with benign markers, reported to the vendor first, and not published as working bypasses. Reports to this project are handled the same way.
