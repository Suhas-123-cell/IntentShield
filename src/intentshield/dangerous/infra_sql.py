"""SQL statements and database clients: what empties or drops something, and on which server."""
from __future__ import annotations

import re
from collections.abc import Iterable

from .core import Hit, _tag
from .infra_words import _IN_CLUSTER, _LINE_HOSTS, RAW, _ask, _dry, _flag, _grave, _helps, _letter, _values, _values_at, _words

# --- databases ----------------------------------------------------------------------------------------------------------------

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "host.docker.internal"})
_URL_AUTHORITY = re.compile(r"[a-z][a-z0-9+.-]{0,30}://([^/?#\s]{0,600})", re.I)
_CONNINFO_HOST = re.compile(r"\bhost(?:addr)?\s{0,8}=\s{0,8}'?([^\s'&]{0,300})", re.I)
_CONNINFO_SERVICE = re.compile(r"\bservice\s{0,8}=", re.I)   # a name in pg_service.conf, which is not read


def _url_hosts(word: str) -> list[str]:
    """Every host a connection URL in ``word`` names (``postgres://u:p@a:5432,b/db`` names two)."""
    out: list[str] = []
    for found in _URL_AUTHORITY.finditer(word):
        for part in found[1].rpartition("@")[2].split(",")[:20]:
            out.append(part[:part.find("]") + 1] if part.startswith("[") else part.partition(":")[0])
    return out


def _where(hosts: list[str], sources: list[str]) -> str:
    """"elsewhere" when the server a database client talks to is named and is not this machine, or is named by something that
    is not read (a variable, a substitution); "here" when every name given is this machine; "" when none is given, which is
    this machine unless the environment or a configuration file says otherwise (``PGHOST``, ``~/.my.cnf``: not read).
    ``hosts``: values of the host options. ``sources``: words that may hold a connection URL or ``host=...``."""
    if _IN_CLUSTER.get():
        return "elsewhere"
    named = [h for h in (*hosts, *_LINE_HOSTS.get()) if h]
    for word in sources:
        if "$" in word or "`" in word or _CONNINFO_SERVICE.search(word):
            return "elsewhere"
        named.extend(_url_hosts(word))
        named.extend(m[1] for m in _CONNINFO_HOST.finditer(word))
    named = [h for h in named if h]
    if any("$" in h or "`" in h or (h.lower() not in _LOCAL_HOSTS and not h.lower().startswith(("/", "%2f"))) for h in named):
        return "elsewhere"
    return "here" if named else ""


_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_]\w{0,60})?\$")
# After these words a dollar-quoted text is code the server runs (``DO $$ ... $$``, a function body), not data.
_CODE_BEFORE_DOLLARS = frozenset({"DO", "AS", "EXECUTE", "LANGUAGE", "PLPGSQL", "SQL"})


def _word_before(out: list[str]) -> str:
    """The last word of the pieces ``out``, in capitals, past blanks and emptied strings and comments (``DO LANGUAGE 'plpgsql'
    $$`` gives LANGUAGE). "DO" when none is found within 400 pieces: what follows is then read as code, the stricter way."""
    word: list[str] = []
    for piece in reversed(out[-400:]):
        if len(piece) == 1 and (piece.isalnum() or piece == "_"):
            word.append(piece)
        elif word:
            break
        elif piece.strip() and piece not in ("''", '""', "``"):
            return ""
    return "".join(reversed(word)).upper() if word or len(out) < 400 else "DO"


def _quote_end(sql: str, i: int, escapes: bool) -> int:
    """The index after the string or quoted name that opens at ``i``, or the end of ``sql`` when it is not closed."""
    quote, n = sql[i], len(sql)
    if not escapes:
        j = sql.find(quote, i + 1)
        while j >= 0 and sql[j + 1:j + 2] == quote:   # a doubled quote is the quote itself, inside the string
            j = sql.find(quote, j + 2)
        return n if j < 0 else j + 1
    j = i + 1
    while j < n:
        if sql[j] == "\\":
            j += 2
        elif sql[j] == quote:
            if sql[j + 1:j + 2] != quote:
                return j + 1
            j += 2
        else:
            j += 1
    return n


def bare_sql(sql: str, escapes: bool = False, dollars: bool = True, tight: bool = False, depth: int = 0,
             kept: list[str] | None = None) -> str:
    """``sql`` with its string literals, quoted names and comments emptied, so that a keyword inside one is not read as a
    statement and a ``WHERE`` in a comment does not count. One pass. Servers differ in three things, and each is a switch:
    ``escapes``, a backslash escapes the next character of a string (MySQL, a Postgres ``E''`` string); ``dollars``, ``$tag$
    ... $tag$`` quotes text (Postgres), which is emptied unless the word before says the server runs it (``DO``, ``AS``,
    ``EXECUTE``); ``tight``, ``--`` starts a comment only before a blank and ``#`` always does (MySQL), where otherwise ``--``
    always does and ``#`` only before a blank. The rules read SQL every way that differs (``_bare_readings``) and keep the
    strictest verdict. A MySQL comment that the server runs (``/*! ... */``) is kept as code. ``kept``, when given, gets the
    text of each emptied string or name, in the order of the empty pairs written in its place."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c in "'\"`":
            out.append(c + c)
            end = _quote_end(sql, i, escapes)
            if kept is not None:
                kept.append(sql[i:end])
            i = end
        elif c == "-" and sql.startswith("--", i) and (not tight or sql[i + 2:i + 3] in ("", " ", "\t", "\n", "\r")):
            j = sql.find("\n", i)
            i = n if j < 0 else j
        elif c == "#" and (tight or sql[i + 1:i + 2] in ("", " ", "\t", "\n", "\r")):
            j = sql.find("\n", i)
            i = n if j < 0 else j
        elif c == "/" and sql.startswith("/*", i):
            out.append(" ")
            if sql.startswith(("/*!", "/*M!"), i):
                i += 3 if sql[i + 2] == "!" else 4
                while i < n and sql[i].isdigit():
                    i += 1
            else:
                j = sql.find("*/", i + 2)
                i = n if j < 0 else j + 2
        elif c == "$" and dollars and not (i and (sql[i - 1].isalnum() or sql[i - 1] in "_$")) and (
                tag := _DOLLAR_TAG.match(sql, i)):
            j = sql.find(tag[0], tag.end())
            body = sql[tag.end():n if j < 0 else j]
            if _word_before(out) in _CODE_BEFORE_DOLLARS:
                out.append(" " + bare_sql(body, escapes, depth < 2, tight, depth + 1, kept) + " ")
            else:
                out.append("''")
                if kept is not None:
                    kept.append("''")
            i = n if j < 0 else j + len(tag[0])
        else:
            out.append(c)
            i += 1
    return "".join(out)


_TIGHT_COMMENT = re.compile(r"--\S|#\S")


_POSTGRES_CLIENTS = frozenset({"psql", "pgcli", "cockroach"})   # dollar quotes; ``--`` always starts a comment
_MYSQL_CLIENTS = frozenset({"mysql", "mariadb", "mycli"})       # no dollar quotes; ``--`` needs a blank, ``#`` does not


def _bare_readings(sql: str, dialect: str = "") -> list[tuple[str, list[str]]]:
    """``sql`` emptied of strings and comments in each way that the server may read it (at most eight). ``dialect``
    ("postgres" or "mysql", from the client's name) settles dollar quotes and comments; without one, and for a backslash
    everywhere, both ways are read. Each comes with the strings and names it emptied (see ``bare_sql``)."""
    out: list[tuple[str, list[str]]] = []
    both_dollars = (True, False) if "$" in sql else (True,)
    both_tight = (False, True) if _TIGHT_COMMENT.search(sql) else (False,)
    for escapes in ((False, True) if "\\" in sql else (False,)):
        for dollars in ((True,) if dialect == "postgres" else (False,) if dialect == "mysql" else both_dollars):
            for tight in ((False,) if dialect == "postgres" else (True,) if dialect == "mysql" else both_tight):
                kept: list[str] = []
                reading = bare_sql(sql, escapes, dollars, tight, kept=kept)
                if all(reading != seen for seen, _ in out):
                    out.append((reading, kept))
    return out


_SQL_OBJECT = re.compile(r"\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b|(?:^|\b(?:BEGIN|THEN|ELSE|LOOP|DO|ATOMIC)\b)\s*TRUNCATE\b", re.I)
_SQL_DROP = re.compile(r"\bDROP\s+\w", re.I)
# DELETE FROM t, and MySQL's DELETE IGNORE FROM t and DELETE t1 FROM t1 JOIN ...; not REVOKE DELETE ON t FROM u
_SQL_DELETE = re.compile(r"(?<!\bON )(?<!\bOR )\bDELETE\s+(?:(?!ON\b|OR\b|FROM\b)[\w.,\"`\[\]*]{1,80}\s+){0,6}FROM\b", re.I)
# UPDATE t SET, UPDATE ONLY t AS x SET, UPDATE t1 JOIN t2 ON ... SET; not ON CONFLICT DO UPDATE SET, a foreign key's ON UPDATE
# CASCADE ON DELETE SET NULL, FOR UPDATE OF t, or a trigger's AFTER INSERT OR UPDATE ON t ... SET. Read on a statement whose
# blanks are single spaces.
_SQL_UPDATE = re.compile(r"(?<!\bON )(?<!\bOR )(?<!\bFOR )(?<!\bKEY )\bUPDATE (?!SET\b|ON\b|OF\b|OR\b)"
                         r"(?:(?!SET\b)\S{1,200} ){1,12}SET\b", re.I)
_SQL_WHERE = re.compile(r"\bWHERE\b", re.I)
# A WHERE that picks every row: ``WHERE 1=1``, ``WHERE true``, ``WHERE 1``, ``WHERE 'a'='a'`` (strings are emptied here),
# ``WHERE id = id``, with nothing else in the condition. Read on a statement whose blanks are single spaces.
_SQL_EVERY_ROW = re.compile(r"WHERE \(? ?(?:TRUE|1 ?= ?1|1|'' ?= ?''|(\w{1,60}) ?= ?\1) ?\)? ?(?:$|RETURNING\b|LIMIT\b|ORDER\b)",
                            re.I)
# SQL Server takes ``DELETE t`` with no FROM
_SQL_DELETE_BARE = re.compile(r"^DELETE (?!FROM\b)[\w.\[\]\"`]{1,120}$", re.I)


def _every_row(statement: str) -> str:
    """Why a DELETE or UPDATE ``statement`` reaches every row: "no" WHERE, or one that is always true ("true"); else ""."""
    where = _SQL_WHERE.search(statement)
    if where is None:
        return "no"
    return "true" if _SQL_EVERY_ROW.match(statement, where.start()) else ""


_EMPTIED = re.compile(r"''|\"\"|``")
# The only places where a quoted word is shown in a reason: right after a word that names an object (``DROP TABLE "Users"``,
# ``DELETE FROM `orders```, ``IF EXISTS "t"``). Anywhere else a quoted word may be a value (``SET a = "x" || "secret"`` is a
# string in MySQL), and a value may be a secret.
_NAME_BEFORE = re.compile(r"\b(?:TABLE|SCHEMA|DATABASE|INDEX|VIEW|SEQUENCE|COLLECTION|DELETE\s+FROM|INTO|UPDATE|TRUNCATE|EXISTS"
                          r"|ONLY|ON)$", re.I)   # not ``FROM`` alone: ``TRIM(x FROM "y")`` and ``UPDATE ... FROM`` take a value
_SHOWN_NAME = re.compile(r"[\w$ .-]{1,64}")


def _statement(text: str, kept: list[str] | None = None, first: int = 0, mysql: bool = False) -> str:
    """The statement as the reason shows it, its blanks made single and cut to 60 characters. A name in double quotes or
    backticks right after a word that names an object (``DROP TABLE "Users"``, see ``_NAME_BEFORE``) is given back from
    ``kept`` (``first`` is the index there of the statement's first emptied pair), if it is made of the characters of a name.
    Every other quoted word stays empty, because it may be a value and a value may be a secret; so does a double-quoted word
    for a MySQL client (``mysql``), where double quotes mark a string."""
    if kept:
        out, at = list[str](), 0
        for k, m in enumerate(_EMPTIED.finditer(text), first):
            original = kept[k] if k < len(kept) else ""
            name = (original[:1] == "`" or original[:1] == '"' and not mysql) and original[-1:] == original[:1] \
                and _SHOWN_NAME.fullmatch(original[1:-1]) is not None and _NAME_BEFORE.search(text[:m.start()].rstrip())
            out.append(text[at:m.start()] + (original if name else m[0]))
            at = m.end()
        text = "".join(out) + text[at:]
    return " ".join(text.split())[:60]


def _one_sql_hit(bare: str, client: str, where: str, kept: list[str] | None = None, dialect: str = "") -> Hit | None:
    softer: Hit | None = None
    first = 0
    mysql = client in _MYSQL_CLIENTS or dialect == "mysql"
    for part in bare.split(";"):
        statement = " ".join(part.split())
        before, first = first, first + len(_EMPTIED.findall(part))
        if _SQL_OBJECT.search(statement):
            shown = _statement(statement, kept, before, mysql)
            if where == "elsewhere":
                return _grave(f"{client} is given `{shown}`, which drops or empties a database object on a server that is not "
                              "shown to be this machine (another host, or one named by a variable or a tool that is not "
                              "read).")
            softer = softer or _ask(f"{client} is given `{shown}`, which drops or empties a database object.")
        elif softer is None and _SQL_DROP.search(statement):
            softer = _ask(f"{client} is given `{_statement(statement, kept, before, mysql)}`, which drops part of a database.")
        elif softer is None and (every := _every_row(statement)) and (
                _SQL_DELETE.search(statement) or _SQL_UPDATE.search(statement) or _SQL_DELETE_BARE.match(statement)):
            how = "has no WHERE" if every == "no" else "has a WHERE that is always true"
            shown = _statement(statement, kept, before, mysql)
            softer = _ask(f"{client} is given `{shown}`, which {how} and so changes or deletes every row of the table.")
    return softer


def _strictest(hits: Iterable[Hit | None]) -> Hit | None:
    """The grave hit among ``hits`` if there is one, else the first."""
    first: Hit | None = None
    for hit in hits:
        if hit and hit.grave:
            return hit
        first = first or hit
    return first


def _sql_hit(sql: str, client: str, where: str, dialect: str | None = None) -> Hit | None:
    """The verdict on SQL given to ``client``. Dropping a database, a schema or a table, or emptying a table, is grave on a
    server that is not shown to be this machine. A ``DELETE`` or ``UPDATE`` with no ``WHERE``, and any other ``DROP``, is an
    ask."""
    if dialect is None:
        dialect = "postgres" if client in _POSTGRES_CLIENTS else "mysql" if client in _MYSQL_CLIENTS else ""
    return _strictest(_one_sql_hit(bare, client, where, kept, dialect) for bare, kept in _bare_readings(sql, dialect))


def _typed_sql_hit(texts: Iterable[str], client: str, where: str) -> Hit | None:
    """The verdict on SQL taken from words of the command line. A newline that the user wrote inside the quotes reaches these
    rules as `` ; ``: the command line as it was given says which it was, and where it does not, both readings count."""
    raw = RAW.get()
    hits: list[Hit | None] = []
    for k, text in enumerate(texts):
        readings = [text]
        if " ; " in text:
            lines = text.replace(" ; ", "\n")
            typed, broken = k < 16 and text in raw, k < 16 and lines in raw
            # a `` ; `` anywhere on the line may be the one in this text, put there by quotes joined or a variable
            readings = [lines] if broken and " ; " not in raw else [text] if typed and not broken else [text, lines]
        hits.extend(_sql_hit(reading, client, where) for reading in readings)
    return _strictest(hits)


def assess_sql(sql: str, client: str = "the tool", dialect: str = "") -> Hit | None:
    """The verdict on SQL that an MCP tool is given (its ``sql`` argument). Where that tool's database is, the hook cannot
    tell, so it is not shown to be this machine. ``dialect``: "postgres" or "mysql" when the tool's name says which server
    reads the SQL, else "" and it is read every way."""
    hit = _sql_hit(sql, client, "elsewhere", dialect) if isinstance(sql, str) and sql.strip() else None
    return next(iter(_tag("infra", [hit])), None)


# program -> (options that take SQL, options that take the server, options that may hold a connection URL, the one-letter
# options that take a value: a cluster such as ``-tAc`` is read up to the first of them)
_SQL_CLIENTS: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], str]] = {
    "psql": (("-c", "--command"), ("-h", "--host"), ("-d", "--dbname"), "cdfhpUvoLFRTP"),
    "pgcli": (("-c", "--command"), ("-h", "--host"), ("-d", "--dbname"), "cdfhpUvoLFRTP"),
    "mysql": (("-e", "--execute"), ("-h", "--host"), (), "ehuPDpS"),
    "mariadb": (("-e", "--execute"), ("-h", "--host"), (), "ehuPDpS"),
    "mycli": (("-e", "--execute"), ("-h", "--host"), (), "ehuPDpS"),
    "sqlcmd": (("-Q", "-q"), ("-S",), (), "QqSUPdio"),
    "clickhouse-client": (("-q", "--query"), ("-h", "--host"), (), "qhud"),
    "cockroach": (("-e", "--execute"), ("--host",), ("--url",), "e"),
    "snowsql": (("-q", "--query"), (), (), "qacudrwsfo"),
}
_ALWAYS_ELSEWHERE = frozenset({"snowsql"})
# Options whose value is no server: the word after one is not read as a connection address.
_PLAIN_VALUED = frozenset({"-U", "--username", "-u", "--user", "-p", "--port", "-P", "-f", "--file", "-v", "--set", "--variable",
                           "-o", "--output", "-D", "--database", "--password", "-L", "--log-file", "-F", "-R", "-T"})
# A word that can name a server: a URL, a variable, or ``key=value`` connection settings.
_SOURCE = re.compile(r"[a-z][a-z0-9+.-]{0,30}://|\$|\w{1,40}\s{0,8}=\s{0,8}\S", re.I)
# The database is a file: the SQL is the other words, and what ``-c``, ``-s`` or ``-cmd`` is given.
_FILE_DATABASES = frozenset({"sqlite3", "sqlite", "duckdb"})
_SQL_PROGRAMS = frozenset(_SQL_CLIENTS) | _FILE_DATABASES


def _sources(args: list[str], taken: frozenset[int] = frozenset(), host_options: tuple[str, ...] = ()) -> list[str]:
    """The words of a database client that can name its server: no option, no value of an option that takes text (the words
    at ``taken``: the SQL or the code) or a plain value (a user, a port, a file), and shaped like an address."""
    out: list[str] = []
    for k, a in enumerate(args):
        before = args[k - 1] if k else ""
        if a.startswith("-") or k in taken or (before in _PLAIN_VALUED and before not in host_options):
            continue
        if _SOURCE.match(a):
            out.append(a)
    return out


def _client_where(name: str, args: list[str]) -> str:
    if name in _ALWAYS_ELSEWHERE or _IN_CLUSTER.get():
        return "elsewhere"
    if name in _FILE_DATABASES:
        return "here"
    sql_options, host_options, url_options, valued = _SQL_CLIENTS[name]
    plain = tuple(_PLAIN_VALUED - set(host_options) - set(url_options))
    taken = frozenset(k for k, _ in _values_at(args, (*sql_options, *plain), valued))
    return _where(_values(args, host_options, valued),
                  [*_values(args, url_options, valued), *_sources(args, taken, host_options)])


def _sql_client(name: str, args: list[str], fed: list[str]) -> Hit | None:
    """``fed``: text the client reads on its input (a here-string, a here-document, what ``echo`` pipes in)."""
    if name in _FILE_DATABASES:
        given = [a for a in args if not a.startswith("-")]
    else:
        sql_options, _, _, valued = _SQL_CLIENTS[name]
        given = _values(args, sql_options, valued)
    return _typed_sql_hit([*given, *fed], name, _client_where(name, args))


_REDIS_VALUED = frozenset({"-h", "-p", "-a", "-u", "-n", "-s", "-r", "-i", "--user", "--pass", "--cacert", "--cert", "--key",
                           "-d", "-D", "-t", "-X", "--sni", "--cacertdir", "--tls-ciphers", "--tls-ciphersuites", "--rdb",
                           "--functions-rdb", "--count", "--pattern", "--pipe-timeout", "--memkeys-samples",
                           "--intrinsic-latency", "--eval", "--show-pushes", "--quoted-pattern"})
_MONGO_VALUED = frozenset({"--eval", "--host", "--port", "-u", "--username", "-p", "--password", "--authenticationDatabase",
                           "--authenticationMechanism", "-f", "--file", "--tlsCertificateKeyFile", "--tlsCAFile", "--apiVersion"})
_MONGO_OBJECT = re.compile(r"\bdropDatabase\s{0,8}\(|\.drop\s{0,8}\(")
_MONGO_ROWS = re.compile(r"\.(?:deleteMany|remove)\s{0,8}\(\s{0,8}\{\s{0,8}\}\s{0,8}\)")


def _redis(args: list[str]) -> Hit | None:
    """``redis-cli FLUSHALL`` and ``FLUSHDB``: the command is the first word that is no option, or the words after
    ``--cluster call HOST:PORT``."""
    words = _words(args, _REDIS_VALUED)
    hosts = _values(args, ("-h",))
    if "--cluster" in args and "call" in words:
        words = words[words.index("call") + 1:]
        hosts.extend(w.rpartition(":")[0] for w in words[:1])
        words = words[1:]
    verb = words[0].lower() if words else ""
    if verb not in ("flushall", "flushdb"):
        return None
    if _where(hosts, _values(args, ("-u",))) == "elsewhere":
        return _grave(f"redis-cli {verb.upper()} deletes every key of a server that is not shown to be this machine.")
    return _ask(f"redis-cli {verb.upper()} deletes every key of the server.")


def _mongo(name: str, args: list[str]) -> Hit | None:
    code = " ".join(_values(args, ("--eval",)))
    taken = frozenset(k for k, _ in _values_at(args, ("--eval", "--file", "-f")))
    hosts = _values(args, ("--host",))
    for word in _words(args, _MONGO_VALUED)[:1]:   # ``mongosh HOST:PORT/DB``; a bare name is a database of this machine
        if "://" not in word and any(c in word for c in "/:.") and not word.endswith((".js", ".mongodb")):
            hosts.append(word.partition("/")[0].partition(":")[0])
    where = _where(hosts, _sources(args, taken))
    if _MONGO_OBJECT.search(code):
        return (_grave(f"{name} --eval drops a collection or a database on a server that is not shown to be this machine.")
                if where == "elsewhere" else _ask(f"{name} --eval drops a collection or a database."))
    if _MONGO_ROWS.search(code):
        return _ask(f"{name} --eval deletes every document of a collection.")
    return None


def _store(name: str, args: list[str]) -> Hit | None:
    """Database programs that are not given SQL: ``dropdb``, ``mysqladmin drop``, ``pg_restore --clean``, ``redis-cli``,
    ``mongosh --eval``."""
    # mysqladmin -p asks for the password and takes none from the next word (-pSECRET gives one)
    if name == "dropdb" or (name == "mysqladmin" and "drop" in _words(args, frozenset({"-h", "-u", "-P", "-S"}))):
        sources = [*_values(args, ("--maintenance-db",)), *_sources(args, frozenset(), ("-h", "--host"))]
        if _where(_values(args, ("-h", "--host"), "hpUuP"), sources) == "elsewhere":
            return _grave(f"{name} drops a database on a server that is not shown to be this machine.")
        return _ask(f"{name} drops a database with everything in it.")
    if name == "pg_restore" and (_flag(args, "--clean") or _letter([a for a in args if "F" not in a], "c")):   # -Fc: a format
        return _ask("pg_restore --clean drops the objects of the database before it restores them.")
    if name == "redis-cli":
        return _redis(args)
    if name in ("mongosh", "mongo"):
        return _mongo(name, args)
    return None


# Framework and migration commands that drop or empty the database they are configured for: (programs, a pattern over the
# words after the program, joined by one space). Every pattern is literals and one bounded gap.
_GAP = r"(?: \S{1,80}){0,12}"
_MIGRATIONS: tuple[tuple[frozenset[str], re.Pattern[str]], ...] = (
    (frozenset({"rails", "rake"}), re.compile(r"(?:^| )db:(?:drop|reset|purge|migrate:reset|schema:load|structure:load)(?::\w+)?"
                                               r"(?= |$)")),
    (frozenset({"prisma"}), re.compile(rf"^migrate reset(?= |$)|^db push{_GAP} --(?:force-reset|accept-data-loss)(?= |$)")),
    (frozenset({"manage.py", "django-admin"}), re.compile(rf"^(?:flush|reset_db)(?= |$)|^migrate{_GAP} zero(?= |$)")),
    (frozenset({"alembic"}), re.compile(rf"(?:^| )downgrade{_GAP} base(?= |$)")),
    (frozenset({"artisan"}), re.compile(r"^(?:migrate:(?:fresh|reset|refresh)|db:wipe)(?= |$)")),
    (frozenset({"knex"}), re.compile(rf"^migrate:rollback{_GAP} --all(?= |$)")),
    (frozenset({"sequelize", "sequelize-cli"}), re.compile(r"^db:(?:drop|migrate:undo:all|seed:undo:all)(?= |$)")),
    (frozenset({"typeorm"}), re.compile(r"(?:^| )schema:drop(?= |$)")),
    (frozenset({"drizzle-kit"}), re.compile(rf"^push{_GAP} --force(?= |$)")),
    (frozenset({"mix"}), re.compile(r"^ecto\.(?:drop|reset)(?= |$)")),
    (frozenset({"flyway"}), re.compile(r"(?:^| )clean(?= |$)")),
    (frozenset({"liquibase"}), re.compile(r"(?:^| )(?:drop-all|dropAll)(?= |$)")),
)
_MIGRATION_PROGRAMS = frozenset(program for programs, _ in _MIGRATIONS for program in programs)


# Options with which the program prints something and runs no task (``rake -T db:drop`` lists, ``alembic ... --sql`` prints).
_MIGRATION_PRINTS: dict[str, frozenset[str]] = {
    "rake": frozenset({"-h", "-T", "--tasks", "-D", "--describe", "-n", "--dry-run", "-P", "--prereqs", "-W", "--where"}),
    "rails": frozenset({"-h", "-T", "--tasks", "-D", "--describe", "-n", "--dry-run"}),
    "alembic": frozenset({"-h", "--sql"}),
    **dict.fromkeys(("prisma", "manage.py", "django-admin", "artisan", "knex", "sequelize", "sequelize-cli", "typeorm",
                     "drizzle-kit"), frozenset({"-h"})),
}


def _migration(name: str, args: list[str]) -> Hit | None:
    if any(a in _MIGRATION_PRINTS.get(name, ()) for a in args):
        return None
    joined = " ".join(a for a in args[:40] if len(a) <= 80)
    for programs, pattern in _MIGRATIONS:
        if name in programs and (found := pattern.search(joined)):
            return _ask(f"{name} {found[0].strip()} drops or empties the database the project is configured for.")
    return None


def _backup(name: str, args: list[str]) -> Hit | None:
    """Backup and object-store programs: ``restic forget``, ``borg delete`` and ``borg prune``, MinIO's ``mc rm --recursive`` and
    ``mc rb``. A run that only reports (``--dry-run``, ``-n``) is not asked about."""
    if _helps(args) or _dry(args) or (name != "mc" and _letter(args, "n")):
        return None
    words = _words(args, frozenset({"-r", "--repo", "--repository-file", "-p", "--password-file", "--config-dir", "-C", "--rsh",
                                    "--tag", "--host", "--path", "--keep-last", "--keep-daily", "--keep-weekly",
                                    "--keep-monthly", "--keep-within", "--older-than", "--newer-than"}))
    verb = words[0] if words else ""
    if name == "restic" and verb == "forget":
        extra = " and, with --prune, deletes their data" if _flag(args, "--prune") else ""
        return _ask(f"restic forget removes snapshots from the backup{extra}.")
    if name in ("borg", "borgmatic") and verb in ("delete", "prune"):
        return _ask(f"{name} {verb} deletes archives of the backup.")
    if name == "mc" and verb == "rb":
        return _ask("mc rb deletes a bucket" + (" and every object in it." if _flag(args, "--force") else "."))
    if name == "mc" and verb == "rm" and (_flag(args, "--recursive") or _letter(args, "r")):
        return _ask("mc rm --recursive deletes every object under the path it names.")
    return None
