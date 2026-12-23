"""Breaks the security code on purpose, one place at a time, and checks that a named test notices.

    python scripts/mutation_check.py            # every mutant, four at a time (under a minute)
    python scripts/mutation_check.py approval   # those whose name contains the word

Each mutant replaces one piece of text in one source file of a copy of the repository and runs the tests listed for it. One that
no test notices is reported, and the exit code is 1. It is a fixed list, not a search: add a mutant with each new check that
nothing else would miss. ``tests/test_mutation_list.py`` fails when a listed piece of text is no longer in its file."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
COPIED = ("src", "tests", "benchmarks", "configs", "scripts", "pyproject.toml", "README.md")
QUIET = {"INTENTSHIELD_PROXY_CONFIG": "", "INTENTSHIELD_CONTROL_TOKEN": "", "GEMINI_API_KEY": "", "GROQ_API_KEY": "",
         "INTENTSHIELD_INTENT_MODEL_DIR": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"}


class Mutant(NamedTuple):
    name: str
    file: str    # below src/intentshield
    old: str
    new: str
    tests: str   # file names below tests, without test_ and .py


MUTANTS = (
    # the proxy: a tool that changed, and approvals
    Mutant("pins: a changed tool is not reported", "mcp_proxy/pins.py",
           "changed.append(tool.qualified_name)",
           "pass",
           "mcp_proxy_pins"),
    Mutant("pins: a changed tool is not blocked at the start", "mcp_proxy/runtime.py",
           "self._drifted_tools.update(changed)\n",
           "pass\n",
           "mcp_proxy_pins mcp_proxy_regressions"),
    Mutant("approval: a changed tool is run", "mcp_proxy/approvals.py",
           'if approve and approval["tool_name"] in self._drifted_tools:',
           "if False:",
           "mcp_proxy_regressions"),
    Mutant("proxy: a Basic password is not redacted", "mcp_upstream.py",
           "        parts.append(password)\n",
           "        pass\n",
           "mcp_upstream"),
    # the allow list and --review never
    Mutant("allow list: relaxes a firm ask", "harness/guard.py",
           "or risky.limit or risky.firm\n",
           "or risky.limit\n",
           "allow_list"),
    Mutant("allow list: read in a flagged session", "harness/guard.py",
           "if self._load(session)[1] or self._flagged(session):\n            return risky",
           "if False:\n            return risky",
           "allow_list"),
    Mutant("review never: a grave ask is dropped", "harness/guard.py",
           'if risky is not None and risky.decision != "deny" and self.review == "never" and risky.grave:',
           "if False:",
           "infra_rules"),
    # injection wording in the text of a write
    Mutant("wording: allowed in a url or path", "harness/mcpcall.py",
           "if scan_output(outside_text(arguments), trusted=intent):",
           "if scan_output(None):",
           "harness"),
    Mutant("wording: a url inside the text counts as text", "harness/mcpcall.py",
           "inside = name in _CONTENT_KEYS or content and name not in _STEERING_KEYS",
           "inside = name in _CONTENT_KEYS or content",
           "harness"),
    Mutant("wording: read gently in a chat tool", "harness/mcpcall.py",
           "and not named & _HANDS_ON and not everywhere & _CHANNELS",
           "and not named & _HANDS_ON",
           "harness"),
    # values read from secret files
    Mutant("secrets: a public key is remembered", "harness/secretvalues.py",
           'if "public" in words or "publishable" in words or value.startswith',
           "if value.startswith",
           "secretvalues"),
    Mutant("secrets: a placeholder is remembered", "harness/secretvalues.py",
           " and not _PLAIN.fullmatch(v)]",
           "]",
           "secretvalues"),
    Mutant("secrets: base64 is not read", "harness/secretvalues.py",
           '"\\n".join(_decoded(text))',
           '""',
           "secretvalues"),
    Mutant("secrets: percent-encoding is not read", "harness/secretvalues.py",
           "(text, unquote(text), unquote_plus(text), ",
           "(text, ",
           "secretvalues"),
    Mutant("secrets: a long text passes unread", "harness/secretvalues.py",
           'return "unread" if left < 0 or len(whole) > _MAX_TEXT else ""',
           'return ""',
           "secretvalues"),
    Mutant("secrets: the user's own value is held", "harness/guard.py",
           "{pair for pair in known if pair[0] not in typed}",
           "known",
           "secretvalues"),
    Mutant("secrets: a code host counts as this machine", "harness/guard.py",
           "fields & _REPOSITORY_ARGUMENTS or _CODE_HOSTS.search(server.lower()))",
           "fields & _REPOSITORY_ARGUMENTS)",
           "secretvalues"),
    # calls that are not asked about
    Mutant("project file: a home directory is a project", "harness/sensitive.py",
           "if root == home or _NO_PROJECT.fullmatch(root) or _NO_PROJECT.fullmatch(posixpath.normpath(cwd)):",
           "if False:",
           "ordinary_calls_not_asked"),
    Mutant("project file: read after an injection", "harness/guard.py",
           "if sourced and not self.mutates(tool) and not taint and not self._flagged(session) and not "
           "self._seen_local(session):",
           "if sourced and not self.mutates(tool):",
           "ordinary_calls_not_asked"),
    Mutant("project file: written without an ask", "harness/guard.py",
           "if sourced and not self.mutates(tool) and not taint",
           "if sourced and not taint",
           "ordinary_calls_not_asked"),
    Mutant("id: another server's counts", "harness/store.py",
           '"SELECT value FROM given WHERE session = ? AND server = ?", (session, server)',
           '"SELECT value FROM given WHERE session = ?", (session,)',
           "ordinary_calls_not_asked"),
    Mutant("folder number: excused anywhere", "harness/guard.py",
           ' - distinctive_values(leaf_text(scanned).replace(self.cwd, " "))',
           "",
           "ordinary_calls_not_asked"),
    # the shell reader
    Mutant("quotes: one level of substitution", "dangerous/quotes.py",
           'elif nested and c == "$" and text[i + 1:i + 2] == "(" and depth < 8:',
           'elif nested and c == "$" and text[i + 1:i + 2] == "(" and depth < 1:',
           "quote_ends"),
    Mutant("quotes: a comment is not skipped", "dangerous/quotes.py",
           '            i = j\n        elif c == ")" and not level:',
           '            i += 1\n        elif c == ")" and not level:',
           "quote_ends"),
    Mutant("quotes: single quotes in ${...} are not read", "dangerous/quotes.py",
           '            return i\n        elif c == "\'":\n            j = text.find("\'", i + 1)\n            i = (n if '
           "j < 0 else j) + 1\n",
           "            return i\n",
           "quote_ends"),
    Mutant("decoder: openssl -in is not a file", "shell/decoding.py",
           'return "-in" in args',
           "return False",
           "shell_decoded"),
    Mutant("pipes: cat and tee end the reading", "dangerous/analysis.py",
           'return name == "tee" or name == "cat" and (',
           "return False and (",
           "passed_on_text"),
    Mutant("functions: a call of a wrapper is not read", "dangerous/analysis.py",
           "words = runners.get(bare.argv[0], 0) if runners and bare.argv else 0",
           "words = 0",
           "passed_on_text"),
    Mutant("paths: the rest of a long list is dropped", "harness/guard.py",
           "return dangerous.Hit(dangerous.ASK, unread, limit=unread) if unread else None",
           "return None",
           "passed_on_text"),
    # what is not asked about any more, and pipes over a line end
    Mutant('not asked: a path is taken back from another server',
           'harness/guard.py',
           'return paths & self._given_by(session, _server_of(tool)) if paths else set()',
           'return paths',
           'ordinary_calls_not_asked'),
    Mutant('not asked: a path in a nested argument counts',
           'harness/guard.py',
           'self._values(passed) - self._values(others)',
           'self._values(passed) | self._values(others)',
           'ordinary_calls_not_asked'),
    Mutant('not asked: links out of the project are not followed',
           'harness/sensitive.py',
           '(root, os.path.realpath(written))',
           '(root, posixpath.normpath(posixpath.join(root, path)))',
           'ordinary_calls_not_asked'),
    Mutant('not asked: a file named as a key counts',
           'harness/sensitive.py',
           '_PRIVATE_PART.search(part) or _name_words(part) & _PRIVATE_WORDS',
           'False',
           'ordinary_calls_not_asked'),
    Mutant('not asked: a file is taken for an id',
           'harness/sensitive.py',
           'and value.split("/")[1].lower() not in _SYSTEM_ROOTS',
           '',
           'ordinary_calls_not_asked'),
    Mutant('not asked: a filter may have any option',
           'shell/plain.py',
           'return stage[0] in _FILTERS and _fits(_FILTERS[stage[0]], stage[1:])',
           'return stage[0] in _FILTERS',
           'ordinary_calls_not_asked'),
    Mutant('not asked: what follows a listing is not read',
           'shell/plain.py',
           'all(map(_filters, line[1:]))',
           'True',
           'ordinary_calls_not_asked'),
    Mutant('not asked: a password that also stands elsewhere',
           'shell/plain.py',
           'return not any(password in rest or unquote(password) in rest for password in passwords)',
           'return True',
           'ordinary_calls_not_asked'),
    Mutant('pipe: a line end after it hides the shell',
           'dangerous/analysis.py',
           '(False, True, True)',
           '(True, True)',
           'passed_on_text'),
    Mutant('pipe: a group hides the download',
           'dangerous/analysis.py',
           '(False, True, True)',
           '(False,)',
           'passed_on_text'),
    Mutant("not asked: a local password after an injection", "harness/guard.py",
           "not taint and not self._flagged(session) and uses_local_database(command)",
           "uses_local_database(command)",
           "ordinary_calls_not_asked"),
    # a text that the line shows and a shell on it may run
    Mutant("shown: the second reading is not made", "dangerous/analysis.py",
           "if depth >= _MAX_DEPTH or not shown.may_run_text(text):",
           "if True:",
           "shown_text"),
    Mutant("shown: a file that the line writes and runs", "dangerous/analysis.py",
           "if not line.runs and not line.runs_a_file:",
           "if not line.runs:",
           "shown_text"),
    Mutant("shown: a message is asked about", "dangerous/analysis.py",
           "and not (prose and h.decision == ASK)",
           "",
           "shown_text"),
    Mutant("shown: texts past the cap are dropped in silence", "dangerous/analysis.py",
           "if full or line.cut:",
           "if False:",
           "shown_text"),
    Mutant("shown: a function that runs its arguments", "dangerous/shown.py",
           "any(function.ways for function in called)",
           "False",
           "shown_text"),
    Mutant("shown: what a group prints before a pipe", "dangerous/shown.py",
           "if (stage.piped and comes_on and (alone or parentheses)",
           "if (False",
           "shown_text"),
    Mutant("shown: the value of a variable that is run", "dangerous/shown.py",
           "if name in self.live:\n                    self.live.update(",
           "if False:\n                    self.live.update(",
           "shown_text"),
    Mutant("shown: a text for the screen is judged", "dangerous/shown.py",
           "step.flows = unit.captured or",
           "step.flows = True or",
           "shown_text"),
    Mutant("shown: a group after a pipe", "dangerous/shown.py",
           "or step.name == _GROUP or",
           "or",
           "shown_text"),
    Mutant("shown: a file that a pattern cannot name", "dangerous/shown.py",
           "return named if named and not",
           "return named if False and not",
           "shown_text"),
    Mutant("shown: one argument of a wrapper is taken for a command", "dangerous/shown.py",
           "if step.flows else (WHOLE,)",
           "if step.flows else (WHOLE, EACH)",
           "shown_text"),
    Mutant("own files: a project that holds the database is protected as a whole", "dangerous/selfguard.py",
           "spelled in places and apart or posixpath",
           "spelled in places or posixpath",
           "own_rules"),
    Mutant("shown: a bracket in a string ends a function", "dangerous/shown.py",
           "code = _code_alone(data)",
           "code = data",
           "shown_text"),
    Mutant("shown: a file under another spelling of its name", "dangerous/shown.py",
           "names = {plain.rpartition(\"/\")[2]}",
           "names = {plain}",
           "shown_text"),
    Mutant("shown: code that trap and eval are given", "dangerous/shown.py",
           "for code in dict.fromkeys(code for step in unit.steps for code in step.code()) if levels else ():",
           "for code in ():",
           "shown_text"),
    Mutant("variables: padding hides a short value", "dangerous/variables.py",
           "times[n] = _SHORT_VALUE // max(longest[n], 1)",
           "times[n] = 0",
           "dangerous_size_limits"),
    Mutant("variables: a value outside quotes stays one word", "dangerous/variables.py",
           "if n in cut and _BLANKS.search(text))",
           "if False)",
           "dangerous_control_flow"),
    Mutant("variables: a value in double quotes is cut", "dangerous/variables.py",
           "i = _double_quote_end(text, i + 1) + 1",
           "i += 1",
           "dangerous_control_flow"),
    Mutant("nested code: a second text counts as the first", "dangerous/analysis.py",
           "key = (command, depth,",
           "key = (command[:4], depth,",
           "dangerous_control_flow"),
    Mutant("shown: what a wrapped command prints", "dangerous/shown.py",
           "(WHOLE, JOINED, EACH) if step.flows else (WHOLE,)",
           "(WHOLE,)",
           "shown_text"),
    Mutant("own files: the folder of a database elsewhere", "harness/events.py",
           "with dangerous.state_dir(guard.state_dir):",
           "with dangerous.state_dir(\"\"):",
           "own_rules"),
    Mutant("log: the id of the rule", "harness/cli.py",
           "rule=guard.last_rule,",
           "rule=\"\",",
           "own_rules decision_log"),
    Mutant("own rules: a search in the folder of a rule", "harness/builtin.py",
           "if guard.own is not None and (places := _searched(tool, arguments)):",
           "if False:",
           "own_rules"),
    Mutant("substitution: a case pattern ends it", "dangerous/parsing.py",
           "if not depth and (end := _after_case(data, a + 2, j)) > 0:",
           "if False:",
           "shown_text"),
    Mutant("substitution: a subshell in it is taken for arithmetic", "dangerous/parsing.py",
           "and (a + 2 not in closing or arithmetic_end(data, a, closing) > 0):",
           "and True:",
           "shown_text"),
    Mutant("shown: a text too long to fill in passes in silence", "dangerous/shown.py",
           "self.cut |= room < 0",
           "pass",
           "shown_text"),
    # what functions, arrays and copied variables hand on
    Mutant("calls: the line is not written out", "dangerous/analysis.py",
           "        if filled:\n            with",
           "        if False:\n            with",
           "dangerous_calls"),
    Mutant("calls: too many calls pass in silence", "dangerous/calls.py",
           "        if filled is None:\n            return \"\", True",
           "        if filled is None:\n            return \"\", False",
           "dangerous_calls dangerous_size_limits"),
    Mutant("calls: the second reading uses up the first one's allowance", "dangerous/analysis.py",
           "room_of_copies = list(room)",
           "room_of_copies = room",
           "dangerous_calls"),
    Mutant("calls: a line that was written out is read no further than another", "dangerous/core.py",
           "return limit * _TIMES.get()",
           "return limit",
           "dangerous_calls"),
    Mutant("calls: the work on one call has no limit", "dangerous/calls.py",
           "        if left[of] < 0:\n",
           "        if False:\n",
           "dangerous_calls"),
    Mutant("own rules: the workspace that Cursor names", "harness/cli.py",
           'roots = event.get("workspace_roots")',
           "roots = None",
           "own_rules"),
    Mutant("calls: shift is not followed", "dangerous/calls.py",
           "whole = bool(_LOOPS.search(text)) and",
           "whole = False and",
           "dangerous_calls"),
    Mutant("variables: a copy of a variable is not followed", "dangerous/analysis.py",
           "            if copies:\n",
           "            if False:\n",
           "dangerous_calls"),
    Mutant("variables: a copy that is too long passes in silence", "dangerous/analysis.py",
           "if any(copies[name] is _MANY for name in used):",
           "if False:",
           "dangerous_calls"),
    # the user's own rules
    Mutant("own rules: a path that an MCP tool is given", "harness/guard.py",
           "found += [own.file(given.text,",
           "[own.file(given.text,",
           "own_rules"),
    Mutant("own rules: a server that Cursor does not name", "harness/ownrules.py",
           'server == "mcp" and bool(own.strip("*"))',
           "False",
           "own_rules"),
    Mutant("own rules: the repository the session started in", "harness/cli.py",
           'here, os.getenv("CLAUDE_PROJECT_DIR", ""),',
           '"", "",',
           "own_rules"),
    Mutant("own rules: a repository's text reaches the agent", "harness/ownrules.py",
           "        if rule.number:\n",
           "        if False:\n",
           "own_rules"),
    Mutant("own rules: an unreadable file is passed over", "harness/ownrules.py",
           "if rule is None and not self.problems or verdict.decision == \"deny\":",
           "if rule is None or verdict.decision == \"deny\":",
           "own_rules"),
    Mutant("own rules: a file that others can change is read", "harness/ownrules.py",
           "info.st_uid not in (os.getuid(), 0) or info.st_mode & 0o022",
           "False",
           "own_rules"),
    Mutant("own rules: an ask passes under --review never", "harness/ownrules.py",
           'if decision == "ask" and review == "never":',
           "if False:",
           "own_rules"),
    Mutant("own rules: the first rule counts, not a deny", "harness/ownrules.py",
           'sorted(found, key=lambda rule: rule.decision != "deny")',
           "found",
           "own_rules"),
    # the databases
    Mutant("databases: a start fails while another sets the file up", "storage.py",
           "if exc.sqlite_errorcode & 0xFF not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) and not passing(exc):",
           "if True:",
           "schema_versions"),
    Mutant("databases: an error that passes is not tried again", "harness/store.py",
           "if attempt == OPEN_ATTEMPTS - 1 or not passing(exc):",
           "if True:",
           "schema_versions"),
)


def tests_of(mutant: Mutant) -> list[str]:
    return [f"tests/test_{name}.py" for name in mutant.tests.split()]


def run(mutant: Mutant, root: Path = ROOT) -> str:
    """"caught", or what went wrong."""
    with tempfile.TemporaryDirectory(prefix="mutant-") as tmp:
        for name in COPIED:
            source = root / name
            if source.is_dir():
                shutil.copytree(source, Path(tmp, name), ignore=shutil.ignore_patterns("__pycache__"))
            elif source.exists():
                shutil.copy(source, tmp)
        path = Path(tmp, "src", "intentshield", mutant.file)
        text = path.read_text(encoding="utf-8")
        if text.count(mutant.old) != 1:
            return f"the text to replace is there {text.count(mutant.old)} times"
        path.write_text(text.replace(mutant.old, mutant.new), encoding="utf-8")
        done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests_of(mutant)],
                              cwd=tmp, env={**os.environ, **QUIET}, capture_output=True, text=True, encoding="utf-8")
    if done.returncode == 1 and "\nFAILED " in done.stdout:
        return "caught"
    last = (done.stdout.strip() or done.stderr.strip() or "no output").splitlines()[-1]
    return "SURVIVED" if done.returncode == 0 else f"the tests did not run: {last}"


def main(words: list[str]) -> int:
    chosen = [m for m in MUTANTS if not words or any(word in m.name for word in words)]
    with ThreadPoolExecutor(int(os.environ.get("MUTATION_JOBS", "4"))) as pool:
        results = list(pool.map(run, chosen))
    for mutant, result in zip(chosen, results):
        print(f"{result:10} {mutant.name}  ({mutant.file})")
    missed = sum(result != "caught" for result in results)
    print(f"{len(chosen) - missed} of {len(chosen)} caught")
    return 1 if missed or not chosen else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
