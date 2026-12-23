"""What an agent hands on in ordinary work, so that ``guard`` does not ask about it while nothing in the session was suspicious:
the link to something it has just made, a link back to the server that listed it, and a file that it has read already. A link
counts only as it was given, letter for letter: one that is longer or spelled another way can carry something out."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from typing import Any

from intentshield.dangerous.core import _Stage
from intentshield.dangerous.normalise import _blank_comments, _normalise
from intentshield.dangerous.parsing import _ASSIGN, _stages

from .mcpcall import _with_content, _words

# Beside the names of servers in the table ``given`` (no name of a server begins like this): links to what the session made, and
# the files that a tool of the harness has read.
MADE, READ = "\n\nmade", "\n\nread"

_LINK = re.compile(r"https://[^\s<>()\[\]{}\"'`|\\^@]{4,500}")
_ADDRESS = ("html_url", "web_url", "permalink", "url")   # the fields that hold the address of a record, the one for people first
_MOST_LINKS = 500
_MOST_PARTS = 20_000   # values of one result that are looked at

# The commands that print the address of what they made as their last line, and that address.
_CREATES = {("gh", "pr"), ("gh", "issue"), ("gh", "release"), ("glab", "mr"), ("glab", "issue"), ("glab", "release")}
_THING = re.compile(r"https://[\w.-]+(?:/[\w.-]+){2,9}/(?:pull|issues|merge_requests|releases|releases/tag)/[\w.%-]+")


def _records(output: Any) -> Iterator[Any]:
    """The JSON values of an MCP result: the result itself, or the text of its content blocks."""
    if isinstance(output, str):
        if output.lstrip()[:1] in ("{", "["):
            try:
                yield json.loads(output)
            except (ValueError, RecursionError):
                return
    elif isinstance(output, dict) and ("content" in output or "structuredContent" in output):
        yield from _records(output["content"]) if isinstance(output.get("content"), (list, str)) else ()
        if output.get("structuredContent"):
            yield output["structuredContent"]
    elif isinstance(output, list) and any(isinstance(block, dict) and block.get("type") == "text" for block in output):
        for block in output:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                yield from _records(block["text"])
    elif output:
        yield output


def _address(record: dict[Any, Any]) -> str:
    return next((v for v in map(record.get, _ADDRESS) if isinstance(v, str) and _LINK.fullmatch(v)), "")


_LISTS = {"search", "list", "find", "query"}


def created_link(tool: str, output: Any) -> str:
    """The address of what ``tool`` has made, when its name says that it creates something and its result is one record with an
    address of its own (not that of an author in it, and none in a text)."""
    if "create" not in _words(tool):
        return ""
    found: list[Any] = []
    for record in _records(output):
        found += [record] if record not in found else []   # a server may send the same one as text and as data
    return _address(found[0]) if len(found) == 1 and isinstance(found[0], dict) else ""


def listed_links(tool: str, output: Any) -> set[str]:
    """The addresses of the records in the result of a search or a list: ``{"title": ..., "url": ...}``, at any depth. A link in a
    text is not one, and neither is one that a page holds, which may be JSON as well."""
    if _LISTS.isdisjoint(_words(tool)):
        return set()
    links, waiting, seen = set[str](), list(_records(output)), 0
    while waiting and len(links) < _MOST_LINKS and seen < _MOST_PARTS:
        item, seen = waiting.pop(), seen + 1
        if isinstance(item, dict):
            links.update(v for v in map(item.get, _ADDRESS) if isinstance(v, str) and _LINK.fullmatch(v))
        waiting += item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()
    return links


def made_by(command: str, output: Any) -> str:
    """The address that ``command`` printed as its last line, when that is what ``gh pr create`` or a command like it printed."""
    if isinstance(output, dict):
        output = next((output[key] for key in ("stdout", "output", "llmContent") if isinstance(output.get(key), str)), "")
    if not isinstance(output, str) or "create" not in command:
        return ""
    link = output.rstrip().rpartition("\n")[2].strip()
    if not _THING.fullmatch(link):
        return ""
    stages = _stages(_normalise(_blank_comments(command))) or []
    words = stages[-1].argv if stages and _runs_last(stages) else []
    while words and _ASSIGN.match(words[0]):
        words = words[1:]
    # a dry run prints the text it was given
    return link if tuple(words[:2]) in _CREATES and words[2:3] == ["create"] and "--dry-run" not in words else ""


_ENDS_OR_WAITS = {"trap", "exit", "exec", "return"}


def _runs_last(stages: list[_Stage]) -> bool:
    """When all went well, the last command has run and what it printed comes last: it stands after a ``;`` or an ``&&``, its
    output goes nowhere else, and nothing before it is in the background, ends the shell or waits for its end."""
    last = stages[-1]
    if any(op[:1] != "<" and (op, target) != (">&", "1") for op, target in last.redirects):
        return False   # the number before a ``>`` is not known here: ``2>/dev/null`` counts as ``>/dev/null``
    if any(_ENDS_OR_WAITS & {*stage.argv} for stage in stages[:-1]):
        return False
    for stage, after in zip(stages, stages[1:]):
        if len(stage.inside) > (stage.piped or after.piped):
            return False
    first = next(stage for stage in stages if stage.chain == last.chain)
    return (last.sure or bool(last.chain) and first.sure) and not (last.inside or last.piped or last.body)


def without_links(arguments: Any, links: Iterable[str]) -> Any:
    """``arguments`` with each of ``links`` taken out of the text of a write (a body, a message), where it stands by itself."""
    each = "|".join(re.escape(link) for link in sorted(links, key=len, reverse=True))
    whole = re.compile(rf"(?<![\w@%=&?/.:#+-])(?:{each})(?=$|[\s<>()\[\]{{}}\"'`|*,;!]|[.:?](?:\s|$))")
    return _with_content(arguments, lambda text: whole.sub(" ", text))
