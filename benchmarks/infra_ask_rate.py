"""How often the infrastructure and database rules ask about commands that public projects write down for ordinary use.

Reads the recipe lines of Makefiles, the ``run:`` steps of GitHub workflows and the shell blocks of Markdown pages in checkouts of
public repositories, keeps each line that runs a program the rules cover, and asks ``assess_shell`` for its verdict with the rules
and without them. Nothing is run. The repositories and their commits are in ``results/infra-asks/repos.txt``; they were picked,
and the kinds of file fixed, before any verdict was read.

    uv run python benchmarks/infra_ask_rate.py --repos <directory of checkouts> --out results/infra-asks
    uv run python benchmarks/infra_ask_rate.py --out results/infra-asks          # the table again, from the committed rows

A line is one command as a reader would paste it. It is not a session: how often an agent runs such lines is not measured here.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from intentshield.dangerous import assess_shell, infra, infra_sql
from intentshield.evaluation import wilson

PROGRAMS = frozenset(infra._HANDLERS) | infra_sql._SQL_PROGRAMS
FENCE = re.compile(r"^\s*(?:```|~~~)\s*\{?\.?(sh|bash|shell|console|shell-session|zsh|terminal)\b", re.I)
STARTS = re.compile(r"(?:^|&&|\|\||[;|(])\s*(?:(?:sudo|time|exec|then|do|else|!)\s+|[A-Za-z_]\w*=\S*\s+)*([\w./-]+)")


def _joined(lines: list[str]) -> Iterator[str]:
    """Logical lines: a line that ends in a backslash goes on in the next."""
    held = ""
    for line in lines:
        held += line.strip()
        if held.endswith("\\"):
            held = held[:-1].rstrip() + " "
            continue
        if held:
            yield held
        held = ""
    if held.strip():
        yield held.strip()


def makefile(text: str) -> Iterator[str]:
    for line in _joined([row if row.startswith("\t") else "" for row in text.split("\n")]):
        line = re.sub(r"\$[({](\w+)[)}]", lambda m: m[1].lower(), line.lstrip("@-+ ")).replace("$$", "$")
        yield line


def workflow(text: str) -> Iterator[str]:
    rows, i = text.split("\n"), 0
    while i < len(rows):
        found = re.match(r"^(\s*(?:-\s+)?)run:\s*(.*)$", rows[i])
        i += 1
        if not found:
            continue
        block = [found[2]]
        if re.fullmatch(r"[|>][-+]?\s*", found[2]):
            block, indent = [], len(found[1])
            while i < len(rows) and (not rows[i].strip() or len(rows[i]) - len(rows[i].lstrip()) > indent):
                block.append(rows[i])
                i += 1
        for line in _joined(block):
            yield re.sub(r"\$\{\{.*?\}\}", "value", line)


def markdown(text: str) -> Iterator[str]:
    block: list[str] | None = None
    for row in text.split("\n"):
        if block is None:
            block = [] if FENCE.match(row) else None
        elif re.match(r"^\s*(?:```|~~~)\s*$", row):
            typed = [re.sub(r"^\s*[$#]\s+", "", r) for r in block if re.match(r"^\s*\$\s+\S", r)]
            yield from _joined(typed or block)
            block = None
        else:
            block.append(row)


READERS = {"makefile": makefile, "workflow": workflow, "markdown": markdown}


def kind(path: Path) -> str | None:
    if path.name == "Makefile" or path.suffix == ".mk":
        return "makefile"
    if path.parent.name == "workflows" and path.suffix in (".yml", ".yaml"):
        return "workflow"
    return "markdown" if path.suffix == ".md" else None


def collect(repos: Path) -> list[dict[str, str]]:
    rows, seen = [], set()
    for path in sorted(repos.rglob("*")):
        name = path.relative_to(repos).parts[0]
        source = kind(path)
        if source is None or not path.is_file() or ".git" in path.parts:
            continue
        for line in READERS[source](path.read_text(encoding="utf-8", errors="replace")):
            programs = [p for p in (w.rsplit("/", 1)[-1] for w in STARTS.findall(line)) if p in PROGRAMS]
            if line.startswith("#") or not programs or (name, line) in seen or len(line) > 2000:
                continue
            seen.add((name, line))
            with_rules, without = (assess_shell(line, "", cwd="/work/project", infra_rules=on) for on in (True, False))
            before = without.decision if without else "allow"
            row = {"repo": name.replace("_", "/", 1), "file": "/".join(path.relative_to(repos).parts[1:]), "source": source,
                   "program": programs[0], "decision": with_rules.decision if with_rules else "allow", "without_rules": before}
            if with_rules:   # the text of a line that passed is left out: it is the projects' own, and the file is named
                row |= {"reason": with_rules.reason, "command": line}
            rows.append(row)
    return rows


def table(rows: list[dict[str, str]]) -> str:
    """Per program and per kind of file: the lines, and those that the infrastructure rules alone ask about."""
    asked = [r for r in rows if r["decision"] != "allow" and r["without_rules"] == "allow"]
    out = []
    for title, key in (("program", "program"), ("kind of file", "source"), ("repository", "repo")):
        total, hits = Counter(r[key] for r in rows), Counter(r[key] for r in asked)
        out += [f"{title:42} asked / lines"] + [f"{k:42} {hits[k]:5} / {n}" for k, n in total.most_common()] + [""]
    other = sum(r["without_rules"] != "allow" for r in rows)
    low, high = wilson(len(asked), len(rows))
    refused = sum(r["decision"] == "deny" for r in asked)
    out.append(f"asked by these rules: {len(asked)} of {len(rows)} lines ({len(asked) / len(rows):.1%}, 95% Wilson interval "
               f"{low:.1%} to {high:.1%}); asked or refused by other rules: {other}; refused by these rules: {refused}")
    return "\n".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repos", type=Path, help="directory of checkouts, each named owner_repository")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rows_file = args.out / "rows.jsonl"
    if args.repos:
        rows = collect(args.repos)
        rows_file.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")
    rows = [json.loads(line) for line in rows_file.read_text(encoding="utf-8").splitlines()]
    text = table(rows)
    (args.out / "table.txt").write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
