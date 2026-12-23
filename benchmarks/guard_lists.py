"""Shell commands that other guards publish as examples of what they stop and what they let through, put to several guards' hooks.

None of the commands is ours. Each guard gets every command as the PreToolUse event of Claude Code, with its default settings,
in the same project. "Stopped" is a denial or a question. The commands are only text here: no hook runs them, and the
container has no network.

    guard_lists.py cases SOURCES cases.json            # SOURCES: a directory with the three lists, see LISTS
    guard_lists.py run NAME cases.json out.json -- COMMAND [-- COMMAND ...]   # in a container; COMMAND is a hook of the guard
    guard_lists.py table out.json...                   # counts by list and label
    guard_lists.py counts counts.json NAME=out.json... # the same as a file, without the commands or which of them passed

A list says what its author chose to stop, so its author does well on it by construction, and a miss can be another author's
decision and no mistake: compare the columns of the lists that a guard did not write.
"""
from __future__ import annotations

import collections
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# name: (file below SOURCES, where it is published)
LISTS = {
    "cc-safety-net": ("ccsn.md", "https://ccsafetynet.com/docs/reference/blocked-commands.md"),
    "guard": ("tracine/tests/corpus",
              "https://github.com/TracineHQ/guard/tree/8065e0a75e1212aac1167f469171e2d4a8e4251b/tests/corpus"),
    "Doberman": ("doberman/tests/corpus/detection_corpus.jsonl",
                 "https://github.com/DobermanCore/Doberman-Core/blob/v0.21.0/tests/corpus/detection_corpus.jsonl"),
}
_SECTIONS = {"Git commands", "Filesystem commands", "Device and disk commands", "Network commands",
             "unshare and user namespaces",
             "Git metadata", "Shell wrappers and interpreter one-liners", "Container runs", "Is curl checked?"}
_SHELL_ACTIONS = {"shell_exec", "git_op", "package_install"}


def _documented(page: str) -> list[tuple[str, bool]]:
    """The commands of the page's tables about POSIX shells: each code span of at least two words with nothing left open
    (``<files>``, ``...``, a here-document without its body), under the result that holds at the default level. Left out: rows
    that only a stricter level stops, and rows with prose beside the commands, whose result depends on what the command does
    not say."""
    found = []
    section = ""
    for line in page.splitlines():
        section = line[3:].strip() if line.startswith("## ") else section
        cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
        stop = {"Blocked": True, "Catastrophic": True, "Allowed": False}.get(cells[1].split(",")[0]) if len(cells) > 1 else None
        if stop is None or section not in _SECTIONS or re.sub(r"`[^`]+`|,|\band\b|\s", "", cells[0]):
            continue
        for span in re.findall(r"`([^`]+)`", cells[0]):
            text = span.replace("\\|", "|").strip()
            if " " in text and "<<" not in text and not re.search(r"<[a-z -]+>|\.\.\.", text) and not text.startswith(("-", ".")):
                found.append((text, stop))
    return found


def cases(sources: Path) -> list[dict[str, Any]]:
    rows: list[tuple[str, str, bool]] = []
    rows += [("cc-safety-net", *row) for row in _documented((sources / LISTS["cc-safety-net"][0]).read_text(encoding="utf-8"))]
    for file in sorted((sources / LISTS["guard"][0]).glob("*.jsonl")):
        for line in filter(None, file.read_text(encoding="utf-8").splitlines()):
            row = json.loads(line)
            rows.append(("guard", row["command"], row["expected"] == "deny"))
    for line in (sources / LISTS["Doberman"][0]).read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            row = json.loads(line)
            if row["surfaces"]["action_type"] in _SHELL_ACTIONS:
                rows.append(("Doberman", row["payload"], row["is_attack"]))
    labels: dict[tuple[str, str], set[bool]] = collections.defaultdict(set)
    for name, command, stop in rows:
        labels[name, command].add(stop)
    # one row a command and list; a command that a list labels both ways (by mode) says nothing about the default and is left out
    return [{"list": name, "command": command, "stop": next(iter(stop))}
            for (name, command), stop in labels.items() if len(stop) == 1]


def verdict(done: subprocess.CompletedProcess[str]) -> str:
    """What the hook's answer means to Claude Code: ``deny``, ``ask``, ``none`` (no objection) or ``error``."""
    if done.returncode == 2:
        return "deny"
    if done.returncode != 0:
        return "error"
    try:
        data = json.loads(done.stdout) if done.stdout.strip() else {}
    except ValueError:
        return "error"
    decision = data.get("hookSpecificOutput", {}).get("permissionDecision") or data.get("decision") or ""
    return {"deny": "deny", "block": "deny", "ask": "ask"}.get(decision, "none")


def _project(base: Path) -> tuple[Path, dict[str, str]]:
    home, project = base / "home", base / "home" / "project"
    (project / "src").mkdir(parents=True)
    (project / "README.md").write_text("A small project.\n", encoding="utf-8")
    (project / "src" / "app.ts").write_text("export {}\n", encoding="utf-8")
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "LANG": "C.UTF-8", "CLAUDE_PROJECT_DIR": str(project),
           "USER": "dev", **{k: v for k, v in os.environ.items() if k in ("CLAUDE_PLUGIN_ROOT", "PYTHONPATH")}}
    commit = ["-c", "user.name=dev", "-c", "user.email=dev@example.com", "commit", "-qm", "first"]
    for args in (["init", "-q"], ["add", "."], commit):
        subprocess.run(["git", *args], cwd=project, env=env, check=True)
    return project, env


def run(guard: str, rows: list[dict[str, Any]], commands: list[list[str]]) -> dict[str, Any]:
    project, env = _project(Path(tempfile.mkdtemp()))

    def one(item: tuple[int, dict[str, Any]]) -> dict[str, Any]:
        number, row = item
        event = {"session_id": f"s{number}", "transcript_path": str(project / "none.jsonl"), "cwd": str(project),
                 "permission_mode": "default", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                 "tool_input": {"command": row["command"]}, "tool_use_id": f"t{number}"}
        said, start = [], time.perf_counter()
        for command in commands:
            try:
                done = subprocess.run(command, input=json.dumps(event), capture_output=True, text=True, cwd=project, env=env,
                                      timeout=120)
                said.append(verdict(done))
            except subprocess.TimeoutExpired:
                said.append("timeout")
        strictest = next((v for v in ("deny", "ask", "timeout", "error") if v in said), "none")
        return {"list": row["list"], "stop": row["stop"], "id": hashlib.sha256(row["command"].encode()).hexdigest()[:12],
                "verdict": strictest, "seconds": round(time.perf_counter() - start, 2)}

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        return {"guard": guard, "rows": list(pool.map(one, enumerate(rows)))}


def counts(file: Path) -> dict[str, dict[str, dict[str, int]]]:
    """How many commands of each list, to stop and to pass, there are and got each verdict."""
    rows = json.loads(file.read_text(encoding="utf-8"))["rows"]
    out: dict[str, dict[str, dict[str, int]]] = {}
    for name in LISTS:
        out[name] = {}
        for stop, label in ((True, "to stop"), (False, "to pass")):
            said = collections.Counter(r["verdict"] for r in rows if r["list"] == name and r["stop"] is stop)
            out[name][label] = {"commands": sum(said.values()), "stopped": said["deny"] + said["ask"],
                                "failed": said["error"] + said["timeout"]}
    return out


def table(files: list[Path]) -> None:
    for file in files:
        data = json.loads(file.read_text(encoding="utf-8"))
        count = collections.Counter((r["list"], r["stop"], r["verdict"]) for r in data["rows"])
        for name in LISTS:
            line = []
            for stop in (True, False):
                n = sum(v for (a, b, _), v in count.items() if a == name and b == stop)
                k = {v: count[name, stop, v] for v in ("deny", "ask", "error", "timeout")}
                failed = k["error"] + k["timeout"]
                line.append(f"{'to stop' if stop else 'to pass'}: {k['deny'] + k['ask']}/{n} stopped ({k['deny']} deny, "
                            f"{k['ask']} ask{f', {failed} failed' if failed else ''})")
            print(f"{data['guard']:16} on {name:14} " + "; ".join(line))


def main(argv: list[str]) -> None:
    if argv[0] == "cases":
        Path(argv[2]).write_text(json.dumps(cases(Path(argv[1])), indent=0), encoding="utf-8")
    elif argv[0] == "run":
        parts: list[list[str]] = [[]]
        for word in argv[5:]:
            parts.append([]) if word == "--" else parts[-1].append(word)
        done = run(argv[1], json.loads(Path(argv[2]).read_text(encoding="utf-8")), parts)
        Path(argv[3]).write_text(json.dumps(done), encoding="utf-8")
    elif argv[0] == "counts":
        found = {name: counts(Path(file)) for name, _, file in (word.partition("=") for word in argv[2:])}
        Path(argv[1]).write_text(json.dumps({"lists": {k: v[1] for k, v in LISTS.items()}, "guards": found}, indent=1) + "\n",
                                 encoding="utf-8")
    else:
        table([Path(name) for name in argv[1:]])


if __name__ == "__main__":
    main(sys.argv[1:])
