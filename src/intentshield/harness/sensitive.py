"""Names the rules look for: where a write sets up code or settings that later sessions run, which arguments of a tool
name a command, a path or text, and how a shell script or a JSON text is recognised."""
from __future__ import annotations

import re
from typing import Any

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
_NAMES_ONLY_TOOLS = ("list", "tree", "info", "exists", "search")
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
