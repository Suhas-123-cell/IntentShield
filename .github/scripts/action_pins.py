"""Fail when a GitHub Action pinned in the workflows is more than one major version behind its latest release.

Every ``uses:`` of another repository's action must be a full commit SHA followed by its tag in a comment
(``uses: actions/checkout@<40 hex> # v7.0.1``); a pin that is not is reported and fails too. For each action the script asks
the GitHub API once for its releases (GITHUB_TOKEN is used when set) and compares the major version in the comment with the
highest major of a published release. Usage:

    action_pins.py [--max-behind 1] [WORKFLOW ...]    (default: .github/workflows/*.yml)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

_USES = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?\s*(?:#\s*(.*))?$")
_SHA = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"^v?(\d+)(?:\.\d+){0,2}$")


@dataclass(frozen=True)
class Pin:
    where: str  # file:line
    repo: str  # owner/name, without a subdirectory
    ref: str
    major: int  # from the version comment


def parse_pins(text: str, path: str) -> tuple[list[Pin], list[str]]:
    """The pins of one workflow file, and one problem line per ``uses:`` that is not a SHA with a version comment."""
    pins: list[Pin] = []
    problems: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        found = _USES.match(line)
        if not found:
            continue
        target, comment = found[1], (found[2] or "").strip()
        if target.startswith(("./", "docker://")):
            continue  # a workflow or action of this repository, or a container image
        where = f"{path}:{number}"
        name, _, ref = target.partition("@")
        repo = "/".join(name.split("/")[:2])
        if not _SHA.fullmatch(ref):
            problems.append(f"{where}: {target} is not pinned to a full commit SHA")
            continue
        version = _VERSION.match(comment.split()[0]) if comment else None
        if not version:
            problems.append(f"{where}: {target} has no version comment such as '# v1.2.3'")
            continue
        pins.append(Pin(where, repo, ref, int(version[1])))
    return pins, problems


def latest_major(releases: list[dict[str, object]]) -> int | None:
    """The highest major version among published, non-prerelease releases whose tag is a version."""
    majors = []
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        version = _VERSION.match(str(release.get("tag_name", "")))
        if version:
            majors.append(int(version[1]))
    return max(majors, default=None)


def fetch_releases(repo: str) -> list[dict[str, object]]:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases?per_page=100",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "action-pins-check",
                 **({"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"} if os.environ.get("GITHUB_TOKEN") else {})},
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 (a fixed https address)
        data = json.load(response)
    if not isinstance(data, list):
        raise ValueError(f"unexpected answer for {repo}: {str(data)[:200]}")
    return data


def check(pins: list[Pin], fetch: Callable[[str], list[dict[str, object]]], max_behind: int = 1) -> tuple[list[str], list[str]]:
    """Report lines and problem lines; ``fetch`` is called once per action."""
    report: list[str] = []
    problems: list[str] = []
    for repo in sorted({pin.repo for pin in pins}):
        try:
            latest = latest_major(fetch(repo))
        except Exception as error:  # a network or API failure is a failure of the check, not a pass
            problems.append(f"{repo}: could not read its releases ({error})")
            continue
        if latest is None:
            problems.append(f"{repo}: no release with a version tag")
            continue
        for pin in (p for p in pins if p.repo == repo):
            line = f"{pin.where}: {repo} pinned at major {pin.major}, latest release major {latest}"
            report.append(line)
            if latest - pin.major > max_behind:
                problems.append(f"{line}: more than {max_behind} major behind; move the pin as CONTRIBUTING.md says")
    return report, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("workflows", nargs="*", type=Path)
    parser.add_argument("--max-behind", type=int, default=1)
    args = parser.parse_args(argv)
    files = args.workflows or sorted(Path(".github/workflows").glob("*.yml"))
    pins: list[Pin] = []
    problems: list[str] = []
    for path in files:
        found, bad = parse_pins(path.read_text(encoding="utf-8"), str(path))
        pins += found
        problems += bad
    report, behind = check(pins, fetch_releases, args.max_behind)
    print("\n".join(report))
    for line in problems + behind:
        print(f"FAIL {line}")
    return 1 if problems or behind else 0


if __name__ == "__main__":
    sys.exit(main())
