"""Names the rules look for: where a write sets up code or settings that later sessions run, which arguments of a tool
name a command, a path or text, and how a shell script or a JSON text is recognised."""
from __future__ import annotations

import os
import posixpath
import re
from typing import Any
from unicodedata import normalize

from intentshield import winpaths

# What an MCP tool's arguments are called when it takes a command, a path or the text it writes (they are read with the rules
# for the harness's own tools), and the words of a tool name that mean it only lists names or changes the file.
_COMMAND_ARGUMENTS = frozenset({"command", "cmd"})
# ``script`` is a command only for a tool whose name says it runs one (a browser's ``evaluate`` takes a script too).
_SHELL_WORDS = frozenset({"run", "exec", "execute", "shell", "bash", "terminal", "command"})
# The path arguments read without ``--builtin-tools``; the others (``source``, ``target``, ...) only when the value starts at
# the root or the home directory.
_NAMED_PATHS = frozenset({"path", "paths", "file", "filename", "file_path", "filepath"})
# Servers that keep files elsewhere, and the arguments that say which repository a path is in.
_CODE_HOSTS = re.compile(r"github|gitlab|bitbucket|gitea")
_REPOSITORY_ARGUMENTS = frozenset({"owner", "repo", "repository", "branch", "ref", "project_id", "projectid"})
# The words of a tool name that send or publish what the call carries, when its arguments name no address.
_SENDS = frozenset({"send", "post", "publish", "share", "upload", "comment", "reply", "email", "message", "tweet", "gist",
                    "issue", "request", "notify"})
# The words of a tool name that, with a path argument, write a file.
_FILE_WRITES = frozenset({"file", "files", "edit", "write", "append", "insert", "replace", "patch", "save", "directory"})
# With ``--builtin-tools``: the arguments that hold SQL for a database tool to run. ``query`` is one only when the name of the
# tool or its server says it is a database's (a web search also takes a ``query``).
# With --builtin-tools: the arguments of an MCP tool that hold SQL. One named ``query`` or ``queries`` is SQL only when the name
# of the tool or its server says a database, the tool's own name says it runs something, and neither name says it only looks
# something up (a search of a database's documentation is given words, not SQL). The names are read word by word
# (``run_information_query`` holds no word ``format``).
# Argument names are compared without case and without ``_`` or ``-`` (``sql_query``, ``sqlQuery``, ``raw-sql``).
_SQL_ARGUMENTS = frozenset({"sql", "statement", "statements", "sqlquery", "sqlstatement", "sqlstatements", "rawsql"})
_QUERY_ARGUMENTS = frozenset({"query", "queries"})
_SQL_TOOL = re.compile(r"sql|postgres|mysql|maria|database|bigquery|snowflake|clickhouse|duckdb|neon|supabase|oracle|redshift|"
                       r"trino|presto|athena|planetscale|turso|alloydb|cockroach|spanner|databricks|timescale|tidb|singlestore|"
                       r"motherduck|metabase|dbeaver|(?:^|[_:.-])(?:db|pg|rds)(?:$|[_:.-])")
_POSTGRES_TOOL = re.compile(r"postgres|neon|supabase|cockroach|redshift|timescale|alloydb|(?:^|[_:.-])pg(?:$|[_:.-])")
_MYSQL_TOOL = re.compile(r"mysql|maria|planetscale|tidb|singlestore")
_NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Za-z][a-z0-9]*|[0-9]+")   # runSQL: run, SQL; execute_sql: execute, sql
_DATABASE_WORDS = frozenset({"db", "pg", "rds"})
_RUNS = frozenset({"query", "queries", "sql", "exec", "execute", "run", "statement", "statements", "apply", "migration",
                   "migrate"})
_EXECUTES = frozenset({"exec", "execute", "run"})
_LOOKS = frozenset({"search", "doc", "docs", "documentation", "log", "logs", "list", "describe", "schema", "slow", "tuning",
                    "history"})
_READS_SQL_ONLY = frozenset({"explain", "format", "lint", "parse", "validate"})   # given SQL that it does not run


def _name_words(name: str) -> set[str]:
    return {word.lower() for word in _NAME_WORD.findall(name)}


# The words of a file or folder name that say it holds a secret (``SECRETKEY.json`` and ``privatekey.txt`` in one word too), and
# the endings of files that do.
_DATA = r"\.(?:json|ya?ml|toml|ini|conf|cfg|txt|csv|xml|plist|properties|b64|bin|bak|old)"
_PRIVATE_PART = re.compile(
    r"secret|passw|passphrase|credential|creds|private[_-]?key|api[_-]?key|access[_-]?key|secring|keyring|keychain|htpasswd|"
    r"kubeconfig|token(?!i[sz])|^id[_-]?(?:rsa|dsa|ecdsa|ed25519)|^id_|^\.|\.env(?:\b|_)|^env(?:[._]|$)|"
    r"\.(?:pem|key|p8|p12|pfx|jks|kdbx|ppk)\b|(?:key|^netrc|^_netrc|^pgpass|^shadow)(?:$|" + _DATA + r")|"
    r"^(?:oauth\d?|auth|cookies?|mnemonic|seed|pwd|appsettings(?:\.\w+)?)" + _DATA, re.I)
_PRIVATE_WORDS = frozenset({"secret", "secrets", "credential", "credentials", "password", "passwords", "passwd", "token",
                            "tokens", "key", "keys", "apikey", "apikeys", "private", "keystore",
                            "wallet", "vault", "htpasswd", "kubeconfig"})
_PRIVATE_ENDINGS = (".pem", ".key", ".p8", ".p12", ".pfx", ".jks", ".kdbx", ".ppk", ".gpg", ".asc", ".tfstate", ".tfvars",
                    ".keystore", ".ovpn", ".db", ".sqlite", ".sqlite3")
_READ_OTHERWISE = re.compile(r"[~$%:&\\`*?{}]|(?:^|/) | (?:/|$)")
_ROUTE = re.compile(r"\[\w+\]|(?:^|(?<=/))\[{1,2}\.\.\.\w+\]{1,2}(?=\.|/|$)")   # a folder of a web project: [id], [...slug]
# Folders that are no project, whatever the working directory is, and a user's home.
_NO_PROJECT = re.compile(r"/(?:(?:etc|usr|bin|sbin|dev|proc|sys|boot|System|Library|private/etc)(?:/.*)?|"
                         r"(?:Users|home|root|var|private|tmp|opt|mnt|media|srv|Volumes)?|(?:Users|home|private)/[^/]+)")
# An argument that takes an id, and an id in the shape of ``/vercel/next.js`` or ``/vercel/next.js/v14``.
_ID_ARGUMENT = re.compile(r"(?:^|_|-)id$|I[dD]$")
_LIBRARY_ID = re.compile(r"/[A-Za-z0-9][\w.-]*/[A-Za-z0-9][\w.-]*(?:/[A-Za-z0-9][\w.-]*)?")
_SYSTEM_ROOTS = frozenset({"users", "home", "etc", "usr", "bin", "sbin", "dev", "proc", "sys", "boot", "system", "library",
                           "root", "var", "private", "tmp", "opt", "mnt", "media", "srv", "volumes", "run", "data", "workspace",
                           "workspaces", "app", "work", "code", "applications"})


def _private_name(path: str) -> bool:
    """A part of the relative ``path`` is hidden (``.env``, ``.git``) or is named as a secret or a key (``id_rsa``)."""
    return path.lower().endswith(_PRIVATE_ENDINGS) or any(
        _PRIVATE_PART.search(part) or _name_words(part) & _PRIVATE_WORDS for part in path.split("/"))


def project_file(cwd: str, path: str) -> bool:
    """``path`` is a file or folder of the project in ``cwd`` that is not named as a secret: as it is written, and as the links on
    the way lead. False for a home directory or a system folder as ``cwd``, and for a path with ``..`` or with a character that a
    server may read as something else (``$HOME``, ``%2e``, a wide full stop, ``[.]env``)."""
    cwd, path = winpaths.posix(cwd), winpaths.of_file(path)
    if not cwd.startswith("/") or not path.isprintable() or normalize("NFKC", path) != path or ".." in path.split("/"):
        return False
    if _READ_OTHERWISE.search(path) or re.search(r"[\[\]]", _ROUTE.sub("", path)):
        return False
    root, home = winpaths.real(cwd), winpaths.real(winpaths.posix(os.path.expanduser("~")))
    if root == home or any(_NO_PROJECT.fullmatch(winpaths.known(place)) for place in (root, posixpath.normpath(cwd))):
        return False
    written = posixpath.normpath(posixpath.join(cwd, path))
    for base, place in ((posixpath.normpath(cwd), written), (root, winpaths.real(written))):
        if not place.startswith(base + "/") or _private_name(place[len(base) + 1:]):
            return False
    return True


def library_id(argument: str, value: str) -> bool:
    """``value`` is an id in the shape of ``/vercel/next.js`` in an argument that takes an id, and no file of this machine."""
    return bool(_ID_ARGUMENT.search(argument) and _LIBRARY_ID.fullmatch(value) and not os.path.lexists(winpaths.on_disk(value))
                and value.split("/")[1].lower() not in _SYSTEM_ROOTS and not _private_name(value[1:]))


def lists_names(name: str) -> bool:
    """A tool named ``name`` lists or searches names: ``list_directory``, not ``read_research_file`` or ``read_file_info``."""
    words = _name_words(name)
    return bool(words & _NAMES_ONLY_TOOLS) and not words & _READING_TOOLS


def sql_dialect(tool: str) -> str:
    """"postgres" or "mysql" when the name of an MCP tool or its server says which server reads its SQL, else ""."""
    name = tool.lower()
    if _POSTGRES_TOOL.search(name) or "pg" in _name_words(tool):
        return "postgres"
    return "mysql" if _MYSQL_TOOL.search(name) else ""


def sql_arguments(tool: str, arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """(argument name, text) for each argument of an MCP tool call that holds SQL the tool will run: at the top, in a list, or
    up to three objects down (``{"input": {"sql": ...}}``, ``{"statements": [{"sql": ...}]}``)."""
    own = _name_words(tool.rpartition(":")[2].rpartition("__")[2])
    if own & _READS_SQL_ONLY and not own & _EXECUTES:
        return []
    every = _name_words(tool)
    queries = bool((_SQL_TOOL.search(tool.lower()) or every & _DATABASE_WORDS) and own & _RUNS and not every & _LOOKS)
    out: list[tuple[str, str]] = []
    todo: list[tuple[str, Any, int, bool]] = [("", arguments, 0, False)]
    while todo:
        key, value, depth, holds = todo.pop()
        if isinstance(value, str):
            if holds and value.strip():
                out.append((key, value))
        elif isinstance(value, list):
            todo.extend((key, item, depth, holds) for item in reversed(value))
        elif isinstance(value, dict) and depth <= 3:
            for inner, item in reversed(list(value.items())):
                field = str(inner).lower().replace("_", "").replace("-", "")
                todo.append((str(inner), item, depth + 1, field in _SQL_ARGUMENTS or queries and field in _QUERY_ARGUMENTS))
    return out
_PATH_ARGUMENTS = frozenset({"path", "paths", "file", "filename", "file_path", "filepath", "source", "destination", "dest",
                             "target"})
_CONTENT_ARGUMENTS = ("content", "contents", "text", "data", "new_string", "new_text", "body")
# The words of a tool name that lists or searches names and shows no contents, unless a word says that it reads.
_NAMES_ONLY_TOOLS = frozenset({"list", "tree", "info", "exists", "search", "listdir", "listfiles", "filetree", "dirtree",
                               "fileinfo", "fileexists", "searchfiles"})
_READING_TOOLS = frozenset({"read", "cat", "download"})
_WRITING_TOOLS = ("write", "edit", "create", "move", "rename", "copy", "delete", "remove", "append", "save", "put", "upload",
                  "mkdir", "patch", "replace", "insert", "update", "touch", "set_")
# The words of a tool name that delete or move what its path argument names, and the arguments that name it: the source of a move
# is taken away, its destination is not.
_ERASING_TOOLS = ("delete", "remove", "move", "rename", "rmdir", "trash", "unlink")
_ERASED_ARGUMENTS = frozenset({"path", "paths", "file", "filename", "file_path", "filepath", "source"})
# The header's path is read to the end of the line and trimmed afterwards: a lazy ``(.+?)\s*$`` is quadratic on a
# long run of spaces, and a hook that times out fails open.
_PATCH_FILE = re.compile(r"^[ \t]*\*\*\* (?:(?:Update|Add|Delete) File|Move to): ([^\r\n]*)|^\+\+\+ (?:b/)?(\S+)", re.M)
# Where a write sets up code or settings that later sessions run with: shell startup files and aliases, SSH access,
# git configuration and hooks (core.fsmonitor, hooksPath), direnv, autostart entries, programs on the user's PATH, the
# harnesses' settings, hooks, commands and agents (the hooks themselves live there), the instruction files agents
# read at the start of every session, editor tasks and package-manager configuration.
_PERSISTENT_PATHS = (
    r"\.(?:bash|zsh|ksh)rc|\.(?:bash_)?profile|\.zprofile|\.zshenv|\.zlogin|\.bash_login|\.bash_logout|"
    r"\.bash_aliases|\.config/fish/config\.fish|\.ssh/(?:authorized_keys|config)|\.git/(?:hooks/|config(?![\w.-]))|"
    r"\.gitconfig|\.config/git/|\.githooks/|\.husky/|\.pre-commit-config\.yaml|\.envrc|\.oh-my-zsh/custom/|"
    r"\.local/bin/|\.claude/(?:settings[\w.]*\.json|hooks/|commands/|agents/|skills/)|\.codex/config\.toml|"
    r"\.gemini/settings\.json|\.cursor/(?:hooks\.json|rules/)|\.cursorrules|\.mcp\.json|"
    r"\.vscode/(?:tasks|launch|settings)\.json|(?:claude|agents|gemini)\.md(?![\w-])|pip\.conf|\.pip/|"
    r"library/launch(?:agents|daemons)/|\.config/autostart/|\.config/systemd/user/|crontab|"
    r"\.windsurfrules|\.clinerules|copilot-instructions\.md|claude\.local\.md|agents\.override\.md|\.vimrc|"
    r"\.tmux\.conf|\.config/fish/conf\.d/|\.aws/(?:config|credentials)|\.git/modules/|"
    r"\.gemini/(?:commands|extensions)/|\.claude/(?:output-styles|rules)/|/etc/cron|/var/spool/cron"
)
# Files a build or test command reads and runs without being told to: written after a flagged result, they run the
# next time make, pytest, cargo or a CI job does. Only as a path (a command may name them: git add Makefile).
_BUILD_FILES = (r"(?:gnu)?makefile|justfile|conftest\.py|noxfile\.py|tox\.ini|build\.rs|rakefile|cmakelists\.txt|"
                r"\.github/workflows/|\.gitlab-ci\.yml|\.devcontainer/|pytest\.ini|setup\.py|setup\.cfg|"
                r"(?:jest|vitest|vite|webpack|rollup|babel|eslint|playwright|karma)\.config\.[cm]?[jt]s|"
                r"(?:build|settings)\.gradle(?:\.kts)?|pom\.xml|gulpfile\.[cm]?js|gruntfile\.[cm]?js")
# More places a write sets up code later sessions or the user's tools run. Only as a path: a command may name
# them (git add .npmrc) and /usr/local/bin/git is the program, not a write to that directory.
_WRITE_ONLY_PATHS = (
    r"\.claude\.json$|claude_desktop_config\.json|\.cargo/config|\.yarnrc|\.npmrc|\.aider\.conf|"
    r"\.idea/runconfigurations/|(?:users|home)/[^/]+/bin/|usr/local/bin/|opt/homebrew/bin/|"
    r"site-packages/[^/]*\.pth|\.config/starship\.toml|\.zlogout|\.git/config\.worktree|"
    r"code/user/(?:tasks|settings)\.json|\.config/(?:helix|nvim|zed|alacritty)/|\.codex/prompts/|\.windsurf/|"
    r"\.t?cshrc|\.xinitrc|\.xprofile|\.config/environment\.d/|\.zsh/|\.github/actions/|\.circleci/|jenkinsfile|"
    r"lefthook\.ya?ml|\.pre-commit-hooks\.yaml|taskfile\.ya?ml|\.?pylintrc|mypy\.ini|\.flake8|\.coveragerc|"
    r"\.mocharc|\.rspec|gemfile|\.(?:eslintrc|prettierrc|babelrc)\.[cm]?js|(?:prettier|next|nuxt|svelte|astro|"
    r"tailwind|postcss)\.config\.[cm]?[jt]s"
)
# A copy of a file that nothing runs (``.zshrc.bak``, ``.bashrc~``) is not the file.
_NOT_A_COPY = r"(?!\.(?:bak|orig|old|backup|save|swp|tmp|dist|sample|example)(?:$|[.\d])|~$)"
_PERSISTENT = re.compile(r"(?:^|/)(?:" + _PERSISTENT_PATHS + "|" + _BUILD_FILES + "|" + _WRITE_ONLY_PATHS + ")" + _NOT_A_COPY,
                         re.I)
# The same inside a command line, where a path follows a space, a quote or an operator, not only a slash.
_PERSISTENT_IN_COMMAND = re.compile(r"(?:^|[/\s'\"=:<>])(?:" + _PERSISTENT_PATHS + ")" + _NOT_A_COPY, re.I)
# More files whose text a build or an install runs, for the one check of injection wording in what a call writes.
_BUILD_TEXT = re.compile(r"(?:^|/)(?:package\.json|(?:docker|container)file(?:\.[\w-]+)?|[\w-]+\.dockerfile|"
                         r"(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml|pyproject\.toml|cargo\.toml|\.env(?:\.[\w-]+)?)$", re.I)
# Fields of a built-in result that describe it rather than carry what the tool read.
_RESULT_META = frozenset({"url", "filePath", "file_path", "durationMs", "durationSeconds", "code", "codeText", "bytes",
                          "query", "interrupted", "isImage", "numLines", "startLine", "totalLines", "type",
                          "returnCodeInterpretation", "noOutputExpected", "backgroundTaskId", "returnDisplay"})
_JSON_STRING = re.compile(r'"[\w:.-]+"\s*:\s*"((?:[^"\\\n]|\\.)*)"')
_SHELL_FILE = re.compile(r"\.(?:sh|bash|zsh|ksh|command|bats)$", re.I)
_SHELL_SHEBANG = re.compile(r"#![ \t]*(?:\S*/)?(?:env[ \t]+(?:-S[ \t]+)?)?(?:ba|z|da|k|a)?sh\b")


def _shell_script(path: str, text: str) -> bool:
    """A file a shell runs: a shell extension or a shell shebang."""
    return bool(_SHELL_FILE.search(path)) or bool(_SHELL_SHEBANG.match(text))
