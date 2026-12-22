"""The pinned-action check (.github/scripts/action_pins.py) and the settings every workflow file shares."""
from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("action_pins", ROOT / ".github" / "scripts" / "action_pins.py")
assert spec and spec.loader
action_pins = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = action_pins  # dataclasses look the module up
spec.loader.exec_module(action_pins)

SHA = "0123456789abcdef0123456789abcdef01234567"
WORKFLOW = f"""jobs:
  test:
    uses: ./.github/workflows/ci.yml
  build:
    steps:
      - uses: actions/checkout@{SHA} # v4.2.2
      - name: x
        uses: "owner/tool/sub/dir@{SHA}"  # v10
      - uses: docker://alpine:3
      - uses: actions/cache@v4
      - uses: actions/setup-node@{SHA}
      - run: echo uses: not-an-action@main
"""


def test_parse_pins_reads_sha_pins_and_reports_the_rest():
    pins, problems = action_pins.parse_pins(WORKFLOW, "w.yml")
    assert pins == [
        action_pins.Pin("w.yml:6", "actions/checkout", SHA, 4),
        action_pins.Pin("w.yml:8", "owner/tool", SHA, 10),
    ]
    assert problems == [
        "w.yml:10: actions/cache@v4 is not pinned to a full commit SHA",
        f"w.yml:11: actions/setup-node@{SHA} has no version comment such as '# v1.2.3'",
    ]


def test_latest_major_skips_drafts_prereleases_and_other_tags():
    releases = [
        {"tag_name": "v9.0.0", "prerelease": True},
        {"tag_name": "v8.1.0", "draft": True},
        {"tag_name": "v3.2.2-node20"},
        {"tag_name": "v3.2.2"},
        {"tag_name": "v7.0.1"},
        {"tag_name": "nightly"},
    ]
    assert action_pins.latest_major(releases) == 7
    assert action_pins.latest_major([{"tag_name": "nightly"}]) is None


def test_check_fails_only_beyond_one_major_and_asks_once_per_action():
    pins = [
        action_pins.Pin("a.yml:1", "o/one", SHA, 6),
        action_pins.Pin("b.yml:1", "o/one", SHA, 6),
        action_pins.Pin("a.yml:2", "o/two", SHA, 3),
        action_pins.Pin("a.yml:3", "o/down", SHA, 1),
    ]
    calls: list[str] = []

    def fetch(repo: str) -> list[dict[str, object]]:
        calls.append(repo)
        if repo == "o/down":
            raise OSError("no network")
        return [{"tag_name": "v7.0.0"}]

    report, problems = action_pins.check(pins, fetch)
    assert sorted(calls) == ["o/down", "o/one", "o/two"]
    assert len(report) == 3
    assert problems == [
        "o/down: could not read its releases (no network)",
        "a.yml:2: o/two pinned at major 3, latest release major 7: more than 1 major behind;"
        " move the pin as CONTRIBUTING.md says",
    ]


def test_this_repository_pins_every_action_by_sha_with_a_version():
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        pins, problems = action_pins.parse_pins(path.read_text(encoding="utf-8"), path.name)
        assert problems == [], problems


WORKFLOW_FILES = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
needs_workflows = pytest.mark.skipif(not WORKFLOW_FILES, reason="the workflow files are not part of this tree")


def _steps(text: str, action: str) -> list[tuple[int, str]]:
    """Each ``uses: <action>@...`` step of a workflow as (line number, the step's own lines up to the next step)."""
    lines = text.splitlines()
    found = []
    for number, line in enumerate(lines):
        match = re.match(r"^(\s*)-\s+uses:\s*" + re.escape(action) + "@", line)
        if not match:
            continue
        end = number + 1
        while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > len(match[1])):
            end += 1
        found.append((number + 1, "\n".join(lines[number:end])))
    return found


@needs_workflows
def test_no_checkout_keeps_the_token_in_the_clone():
    # No job of these workflows pushes, so no checkout needs the token in .git/config.
    seen = 0
    for path in WORKFLOW_FILES:
        for number, step in _steps(path.read_text(encoding="utf-8"), "actions/checkout"):
            seen += 1
            assert re.search(r"^\s+persist-credentials:\s*false\s*$", step, re.M), f"{path.name}:{number} keeps credentials"
    assert seen


@needs_workflows
def test_the_uv_version_is_the_same_everywhere_it_is_written():
    versions: dict[str, str] = {}
    for path in WORKFLOW_FILES:
        for number, step in _steps(path.read_text(encoding="utf-8"), "astral-sh/setup-uv"):
            found = re.search(r"^\s+version:\s*[\"']?([^\"'\s#]+)", step, re.M)
            assert found, f"{path.name}:{number} does not pin the uv version"
            versions[f"{path.name}:{number}"] = found[1]
    dockerfile = ROOT / "Dockerfile"
    if dockerfile.is_file():
        for number, line in enumerate(dockerfile.read_text(encoding="utf-8").splitlines(), 1):
            found = re.search(r"ghcr\.io/astral-sh/uv:([^\s@]+)@sha256:[0-9a-f]{64}\s", line)
            if found:
                versions[f"Dockerfile:{number}"] = found[1]
    assert versions
    assert len(set(versions.values())) == 1, versions


@needs_workflows
def test_every_push_runs_the_release_notes_script():
    # The notes of a release come from this script; build.yml runs it for the current version on every push.
    text = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
    assert "changelog_notes.py" in text
    assert "tags:" not in text.split("jobs:")[0], "build.yml runs on every push and pull request, not only for a tag"
