"""The release notes script (.github/scripts/changelog_notes.py): one version's CHANGELOG.md section, links made absolute."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("changelog_notes", ROOT / ".github" / "scripts" / "changelog_notes.py")
assert spec and spec.loader
changelog_notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog_notes)

CHANGELOG = """# Changelog

## Unreleased

- Not released yet.

## 1.2.0 - 2026-01-02

### Fixed

- A fix, see [the rules](docs/rules.md#terms), [the guide](./docs/guide.md), [below](#notes), [a site](https://example.org/x)
  and <mailto:someone@example.org>.

## 1.1.0 - 2026-01-01

- Older.
"""


def test_section_is_the_body_between_its_heading_and_the_next():
    assert changelog_notes.section(CHANGELOG, "1.2.0").splitlines()[0] == "### Fixed"
    assert changelog_notes.section(CHANGELOG, "1.2.0").endswith("<mailto:someone@example.org>.")
    assert changelog_notes.section(CHANGELOG, "1.1.0") == "- Older."


@pytest.mark.parametrize("version", ["1.3.0", "1.2", "Unreleased"])
def test_a_version_without_a_dated_section_is_none(version):
    assert changelog_notes.section(CHANGELOG, version) is None


def test_relative_links_point_at_the_tag_and_others_are_kept():
    body = changelog_notes.absolute_links(changelog_notes.section(CHANGELOG, "1.2.0"), "owner/repo", "v1.2.0")
    assert "[the rules](https://github.com/owner/repo/blob/v1.2.0/docs/rules.md#terms)" in body
    assert "[the guide](https://github.com/owner/repo/blob/v1.2.0/docs/guide.md)" in body
    assert "[below](#notes)" in body
    assert "[a site](https://example.org/x)" in body


def test_main_takes_the_tag_name_and_fails_on_a_missing_section(tmp_path, capsys):
    path = tmp_path / "CHANGELOG.md"
    path.write_text(CHANGELOG, encoding="utf-8")
    assert changelog_notes.main(["v1.1.0", "--changelog", str(path)]) == 0
    assert capsys.readouterr().out == "- Older.\n"
    assert changelog_notes.main(["v9.0.0", "--changelog", str(path)]) == 1
    assert "no non-empty '## 9.0.0 - <date>' section" in capsys.readouterr().err


def test_the_released_versions_of_this_repository_have_notes():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    for version in ("0.4.6", "0.4.5"):
        body = changelog_notes.section(text, version)
        assert body and body.startswith("### ") and "\n## " not in body
